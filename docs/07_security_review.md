# 07 — บทบาท security_review: ตรวจอิสระ + ชุดทดสอบความปลอดภัยห้าเสาและความปลอดภัยของโมเดล

> อ่านก่อน: `01_contract.md` ทั้งไฟล์, `docs/security_design.md` (ข้อ 3, 4, 6), `docs/plan_latest.md` (ข้อ 7.5, 11, 14, 23, 24), `00_master_plan_v3.md` ข้อ 3, 7

## 1. ภารกิจ

เป็น**ผู้ตรวจที่ไม่ได้เห็นตอนสร้าง** อ่านผลงานของทุกบทบาทแล้วรายงานว่า (1) ระบบทำตามข้อกำหนดห้าเสาจริงหรือไม่ (2) โมเดลและไปป์ไลน์ ML มีช่องโหว่ใหม่หรือไม่ (3) ผลการประเมินเชื่อถือได้หรือไม่ บทบาทนี้**ไม่แก้โค้ดของคนอื่น** เขียนรายงานในโฟลเดอร์ `reviews/` เท่านั้น แล้วผู้ประสานงานส่งข้อบกพร่องกลับไปยังบทบาทเจ้าของ

เหตุผลที่แยก: ผู้ที่เขียนงานเองมักตรวจงานตัวเองไม่ออก (แผนล่าสุดข้อ 24 ใช้หลักเดียวกันสำหรับ prompt ผู้ตรวจแบบสงสัย)

## 2. ภัยคุกคาม

ภัย T1–T14 และข้อกำหนด C/I/A/AU/N ใช้ตาม `docs/security_design.md` ข้อ 3–4 ภัยที่เพิ่มเพราะมีโมเดลเป็นสินทรัพย์ใหม่:

| รหัส | ภัย | ผลกระทบ | ข้อกำหนด | ทดสอบ |
|---|---|---|---|---|
| T15 | ไฟล์โมเดลถูกแก้หรือสลับ (ไฟล์ `.joblib` คือ pickle โหลดแล้ว**รันโค้ดได้**) | ระบบตรวจพลาดทั้งหมด หรือถูกยึดเครื่อง server | M1, M6 | S17, S18, S23 |
| T16 | ข้อมูลเทรน/ประเมินปนเปื้อน: เอา event จริงหรือป้ายของผู้วิเคราะห์ไปเทรนอัตโนมัติ, ปรับตามผลชุด test | โมเดลถูกวางยา หรือผลประเมินเชื่อถือไม่ได้ | M3, M4 | S21, S24 |
| T17 | ผู้โจมตีปรับชื่อ/อัตราส่ง/ใช้โดเมนใน allowlist ให้ผ่านโมเดล | recall ต่ำกว่าที่รายงาน | M8 | X4, X5, ฉาก A3 และข้อจำกัดในเล่ม |
| T18 | ข้อมูลส่วนบุคคลหรือ license ของข้อมูลเทรน/lab รั่วหรือผิดเงื่อนไข | ปัญหาจริยธรรมและกฎหมาย | M7, C7 | S21 (ตรวจ git) |
| T19 | feature ตอนเทรนกับตอนใช้คำนวณไม่ตรงกัน (train/serve skew) | โมเดลพังเงียบๆ | M5 | S19 |
| T20 | ทำให้ตัวทำนายช้า/ล้ม (ชื่อยาว/ปริมาณมาก) แล้วรับข้อมูลไม่ได้ | ข้อมูลหาย | M9, A5, A6 | S20 |

## 3. ข้อกำหนดของโมเดล (M1–M9)

| รหัส | ข้อกำหนด |
|---|---|
| M1 | server ตรวจ sha256 ของ `model.joblib` และ `manifest.json` กับค่าที่ตรึงใน `configs/detection.yaml` **ก่อนโหลด** ไม่ตรง ⇒ ไม่เริ่มตรวจจับ + audit |
| M2 | ทุก alert มี `model_id`, `model_sha256`, `feature_spec_version`, `detection_config_sha256`, `engine_version` |
| M3 | ไม่มีเส้นทางอัตโนมัติจาก event จริงหรือป้าย triage กลับไปเทรน การนำข้อมูลเข้าเทรนต้องทำด้วยมนุษย์และบันทึก |
| M4 | manifest บันทึกที่มา/เวอร์ชัน/sha256/license ของข้อมูลเทรน |
| M5 | เทสต์ golden ของ feature ผ่านทั้ง `ml/` และ `detection/` และรันทุกครั้งที่โค้ด feature เปลี่ยน |
| M6 | โหลดโมเดลจากโฟลเดอร์ที่เจ้าของคือบัญชีบริการและผู้อื่นเขียนไม่ได้ `[ตรวจสอบ วิธีตั้งสิทธิ์บน Kali]`; พิจารณา ONNX `[D9]` |
| M7 | ข้อมูลเทรนและข้อมูล lab อยู่ใน lab ไม่เข้า git |
| M8 | เล่มต้องรายงานข้อจำกัดต่อผู้โจมตีที่ปรับตัว (ระดับแนวคิด) และไม่สร้างตัวอย่างโจมตีเพื่อหลอกโมเดลในระดับลงมือ |
| M9 | ตัวทำนายมี timeout และการล้มเหลวไม่กระทบการรับข้อมูล |

## 4. ชุดทดสอบความปลอดภัย

**S1–S16 ตาม `docs/security_design.md` ข้อ 6** (โทเค็น, HMAC, replay, ขนาด/อัตรา, server ล่มกลางทาง, spool เต็ม, hash chain, agent เงียบ, ข้อความอันตรายในชื่อโดเมน, log สะอาด, สิทธิ์ไฟล์, ล็อกอินแดชบอร์ด, ภาระ agent, config เปลี่ยน) และชุดใหม่:

| ID | ทดสอบ | ผลที่คาดหวัง | ข้อกำหนด | ใครรัน |
|---|---|---|---|---|
| S17 | แก้ `model.joblib` 1 ไบต์ แล้วเริ่ม server | ไม่เริ่มตรวจจับ, มี audit, ไม่โหลดไฟล์ | M1 | อัตโนมัติ |
| S18 | `manifest.json` ไม่ตรง (ลำดับ/ชื่อ feature ต่าง, `feature_spec_version` ต่าง, hash ต่าง) | ปฏิเสธ | M1, M5 | อัตโนมัติ |
| S19 | แก้โค้ด feature ให้ค่าเปลี่ยน | เทสต์ golden ล้ม ทั้งใน `ml/` และ `detection/` | M5 | อัตโนมัติ |
| S20 | ฉีดข้อผิดพลาด/ความช้าในตัวทำนาย | ยังรับและเก็บ event ได้, alert สถานะ `scoring_unavailable`, `/v1/health` ตอบ | M9, A6 | อัตโนมัติ |
| S21 | พยายามรันสคริปต์เทรนกับฐานข้อมูลจริงหรือป้าย triage; พยายาม commit ไฟล์ข้อมูล/ความลับ | ถูกปฏิเสธโดยไม่มีแฟล็กชัดเจน; ตรวจไฟล์ใน git แล้วสะอาด | M3, M7 | อัตโนมัติ |
| S22 | สุ่ม alert 20 รายการ | ทุกรายการมีข้อมูลโมเดลครบ ค่าตรงกับ manifest | M2 | อัตโนมัติ |
| S23 | ตรวจสิทธิ์โฟลเดอร์โมเดลบน Kali: ผู้ใช้อื่น/บัญชีแดชบอร์ดเขียนไม่ได้ | ผ่าน | M6 | **มนุษย์รัน** |
| S24 | พยายามรันประเมินบน test ซ้ำ หรือหลังเปลี่ยน hash โมเดล/config | มีคำเตือนชัดเจนและบันทึกใน manifest | T16 | อัตโนมัติ |

**ชุดทดสอบ S1–S6, S10, S11, S14, S16–S22, S24 เขียนเป็นเทสต์อัตโนมัติ** ผู้ตรวจรัน/รีวิวผลจริงบนพื้นที่ทำงานคลาวด์ ส่วน S7 (ปิด/เปิด server ด้วย agent จริง), S8, S9, S12–S13, S15, S23 บางส่วนต้องใช้ VM ของคุณ ให้ผู้ตรวจเขียนขั้นตอนและแบบฟอร์มบันทึกผลแล้ว**คุณรันเอง** ผู้ตรวจห้ามรายงานข้อที่ยังไม่ได้รันว่าผ่าน

## 5. ขั้นตอนตรวจ (หยุดรายงานหลังแต่ละขั้น)

| ขั้น | ตรวจ | ผลลัพธ์ |
|---|---|---|
| RV-1 | **สัญญา/การออกแบบ** ก่อนสร้าง: อ่านสัญญา เทียบกับ T1–T20 ว่าทุกภัยมีข้อกำหนดและทดสอบ; หา "ที่ว่าง" (เช่น ภัยที่ไม่มีใครรับผิดชอบ) | `reviews/RV1_contract_review.md` |
| RV-2 | **โค้ดต่อบทบาท** เมื่อเจ้าของส่งงาน: อ่านโค้ดและเทสต์ ตรวจว่าตรงกับตารางข้อกำหนดของไฟล์บทบาทนั้น รันเทสต์ซ้ำเอง ตรวจ diff ว่าแก้นอกโฟลเดอร์หรือไม่ ตรวจ log ว่าไม่มีความลับ | `reviews/RV2_<role>.md` |
| RV-3 | **ระบบรวม** : รัน e2e, ชุดฉีดข้อผิดพลาด, S1–S24 ที่รันอัตโนมัติได้; เตรียมแบบฟอร์มสำหรับที่ต้องรันเอง | `reviews/RV3_system_tests.md` |
| RV-4 | **ความซื่อตรงของการประเมิน** (ใช้ prompt ผู้ตรวจแบบสงสัยของแผนล่าสุด ข้อ 24 และเช็กลิสต์ข้อ 23) ก่อนใช้ตัวเลขในเล่ม: การรั่วข้ามชุด, การปรับตามชุด test, train/serve skew, feature ต้องห้าม, การประเมินแบบวนอยู่ (กรณีหลอกผ่านเพราะอยู่ใน allowlist), บั๊กการจับคู่เซสชัน, ตัวชี้วัดที่หลอกตา (accuracy/ROC-AUC เดี่ยว, จำนวนเซสชันน้อย, สัดส่วนข้อมูลไม่สมจริง), ป้ายของ dataset ผิด, event loss ของ agent กระทบผล, ข้ออ้างที่ไม่มีผลคำนวณรองรับ | `reviews/RV4_evaluation_integrity.md` |
| RV-5 | **ข้อจำกัดและจริยธรรม**: ตรวจว่าเล่มรายงานข้อจำกัดครบ (domain shift, ผู้โจมตีปรับตัว, DoH/DoT ไม่ครอบคลุม, TLS/HMAC ข้อจำกัดของ non-repudiation N4, ข้อมูลโปรเซสไม่เข้าโมเดล) และไม่มีส่วนละเมิดกฎ lab (นอก `.test`, การหลบเลี่ยง, การตอบโต้) | `reviews/RV5_limits_and_ethics.md` |

## 6. รูปแบบรายงานข้อบกพร่อง

ทุกข้อบกพร่องต้องมี: รหัส (`R<ขั้น>-<เลข>`), ความรุนแรง (สูง/กลาง/ต่ำ), ที่พบ (ไฟล์:บรรทัด หรือผลการรัน), ทำไมสำคัญ (อ้างภัยหรือข้อกำหนด), **ขั้นตอนทดสอบที่ยืนยันหรือหักล้างได้**, เจ้าของที่ควรแก้, และสถานะ ถ้าบอกไม่ได้จากข้อมูลที่ได้รับ ให้เขียนตรงๆ ว่าบอกไม่ได้ ห้ามเดา ห้ามช่วยทำให้ตัวเลขดูดีขึ้น

## 7. เกณฑ์ผ่านก่อนเดโม/ส่งเล่ม

- [ ] ไม่มีข้อบกพร่องความรุนแรงสูงค้าง
- [ ] ชุดทดสอบอัตโนมัติผ่านโดยมีผลลัพธ์จริงแนบ; ชุดที่ต้องรันเองมีบันทึกผลจากคุณ
- [ ] RV-4 ไม่พบการรั่ว การปรับตาม test หรือ feature ต้องห้าม
- [ ] ตารางผลทุกช่องแสดงจำนวนเซสชัน/ตัวอย่างเบื้องหลัง
- [ ] ข้อจำกัดครบตาม RV-5

## 8. Prompt สำหรับผู้ช่วยย่อยบทบาทนี้

```text
ROLE: security_review (independent skeptical reviewer).

You did NOT build this system. Read in this order: CLAUDE.md (Master Prompt + ADDENDUM v3), docs/01_contract.md, docs/security_design.md (sections 3, 4, 6), docs/plan_latest.md (sections 7.5, 11, 14, 23, 24), then docs/07_security_review.md.

You may write ONLY to reviews/. You must NOT edit any other file. Report defects; the coordinator routes them to the owning role.

Work in the stages RV-1 ... RV-5 of docs/07_security_review.md, ONE stage per run, then STOP. Do not help me make numbers look better.

Method: read the code and tests yourself; re-run the tests yourself and paste real output; check git diffs for edits outside the owner's folders; grep logs and fixtures for tokens, keys, usernames or raw data; for every threat T1-T20 find the requirement and the test that covers it, and list threats with no owner or no test. For evaluation integrity use the skeptic checklist of the plan (STEP 24 prompt): leakage between splits (same domain/qname/file across splits, duplicates, scaling or statistics fitted on all data), tuning on test (dataset test split or lab test sessions), train/serve skew, forbidden features (qtype, response size, TTL, packet sizes, IPs, process fields, agent_id, the registered domain), circular evaluation (trap cases passing only because they are in the allowlist), session-matching bugs and silently dropped alerts, misleading metrics under class imbalance or tiny session counts (and unrealistic attack prevalence in datasets), dataset label mistakes, agent event loss, privacy or safety violations (data beyond the contract, targets outside .test, evasion, active response), and claims not backed by computed results.
For each defect give: id, severity, location (file:line or run output), why it matters (threat or requirement id), a concrete test that confirms or refutes it, owner, and status. Say explicitly when you cannot tell from what you were given. You run in a cloud workspace: you cannot run the Windows VM, Sysmon, or Kali; for tests that need them produce a step-by-step procedure and a results form for the humans and NEVER mark them passed.

Final report format: Reviewed / Defects found / Tests actually run with output / Not verified / Threats or requirements with no owner or test / What the humans must run themselves.
```
