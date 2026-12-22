# 05 — บทบาท dashboard: หน้าจอสำหรับฝ่าย security

> อ่านก่อน: `01_contract.md` (ข้อ 5, 6, 12), `docs/plan_latest.md` (ข้อ 7.3, 7.6 และ prompt ขั้น 12), `docs/security_design.md` (I8, C9, AU3, N1), `00_master_plan_v3.md` ข้อ 7

## 1. ภารกิจ

ทำหน้าจอที่ผู้วิเคราะห์ฝ่าย security ใช้ **ดูว่ามีอะไรน่าสงสัย, ทำไมระบบถึงคิดอย่างนั้น, มาจากเครื่องและโปรแกรมไหน, และตัดสินใจติดตามต่อ** โดยแสดงผลจาก API ของ server อย่างเดียว (ไม่แตะฐานข้อมูลหรือโมเดลโดยตรง)

อาจารย์ขอแดชบอร์ดสำหรับฝ่าย security แต่ยังไม่ระบุขั้นต่ำ `[รอตัดสินใจ D6]` จึงกำหนดขั้นต่ำด้านล่างเพื่อให้ทำงานได้ และปรับเมื่อได้คำตอบ

## 2. ขอบเขต

| ทำ | ไม่ทำ |
|---|---|
| หน้าเว็บที่อ่านจาก `/api/v1/*` (สัญญา ข้อ 5) | แก้ไขโมเดล, เกณฑ์, allowlist จากหน้าเว็บ |
| ล็อกอิน/ออกจากระบบ, triage alert | ส่งการแจ้งเตือนออกนอก lab (อีเมล มือถือ) |
| ตาราง, ตัวกรอง, กราฟพื้นฐาน | ใช้ CDN, ฟอนต์/สคริปต์จากอินเทอร์เน็ต (lab ไม่มีเน็ต) |
| แสดงข้อมูลที่ผู้โจมตีควบคุมได้อย่างปลอดภัย | สั่งปิดโปรเซสหรือบล็อกโดเมน |

**โฟลเดอร์ที่แก้ได้:** `dashboard/` (หน้า HTML/CSS/JS ธรรมดาที่ server เสิร์ฟจาก `dashboard/static/`) ต่างจากแผนล่าสุดที่ใช้ Jinja เล็กน้อย เพื่อแยกบทบาทกับ server ชัดเจน ถ้าทีมอยากใช้ Jinja ให้ยื่น CR เพราะต้องแก้ขอบเขตของ `server/`

## 3. หน้าจอขั้นต่ำ (D6)

| หน้า | เนื้อหา |
|---|---|
| **Overview** | จำนวนแจ้งเตือนตามระดับ (HIGH/MEDIUM/INFO) ในช่วงเวลาที่เลือก, กราฟแจ้งเตือนต่อเวลา, จำนวน agent ออนไลน์/เงียบ, การ์ดโมเดลที่ใช้ (id, hash ย่อ, วันที่เทรน) |
| **Alerts** | ตารางเรียงใหม่สุดก่อน: เวลา UTC, ระดับ, agent, โดเมนที่จดทะเบียน, qname (ตัดย่อ), p, โปรเซสต้นทาง; ตัวกรอง: ระดับ, agent, โดเมน, สถานะ, ช่วงเวลา; สลับมุมมอง alert / incident |
| **Alert detail** | qname เต็ม (defang), registered domain, p, ระดับ, allowlisted หรือไม่, ค่า feature 5 อันดับแรก, **กล่อง "โปรเซสต้นทาง (แสดงผลเท่านั้น)"** (ชื่อ, พาธ, PID, GUID, tags; ถ้า `null` ให้ขึ้น "ไม่ทราบโปรเซส"), กล่อง "ระบบตัดสินอย่างไร" (model id/hash, FEATURE_SPEC, config hash), alert อื่นใน incident เดียวกัน, ฟอร์ม triage (สถานะ + หมายเหตุ) |
| **Agents** | agent_id, heartbeat ล่าสุด, ออนไลน์/เงียบ, forward_mode, spool, event ที่หาย/ช่องว่าง, จำนวนที่ถูก pre-filter, เวอร์ชัน |
| **Model** | model id, sha256, เกณฑ์ `t_med/t_high`, ข้อมูลที่ใช้เทรน, ผลบน validation (สรุป), **ข้อจำกัดที่ทราบ** (ข้อความจาก model card) |

เสริม `[เลือก]`: หน้า Audit (เฉพาะ admin), ส่งออก CSV ของ alert ที่กรองแล้ว

## 4. กติกาการแสดงผลที่ห้ามผ่อน

1. **ข้อมูลทุกอย่างที่มาจาก agent เป็นข้อมูลที่ผู้โจมตีควบคุมได้** (qname, ชื่อและพาธโปรเซส, หมายเหตุ triage) ให้ใส่หน้าเว็บด้วย `textContent`/`createTextNode` เท่านั้น **ห้ามใช้ `innerHTML`, `insertAdjacentHTML`, `document.write` กับข้อมูลเหล่านี้** (I8, S11)
2. **qname แสดงแบบ defang** (เช่น `exfil-lab[.]test`) และ**ไม่เป็นลิงก์**เด็ดขาด เพื่อไม่ให้ผู้วิเคราะห์เผลอคลิก
3. **ไม่ใช้ทรัพยากรภายนอก** (CDN, ฟอนต์, ไอคอนออนไลน์): ใส่ไลบรารีกราฟ (ถ้าใช้) แบบ vendored ในโฟลเดอร์ หรือวาด SVG เอง
4. ระดับความรุนแรงแสดงด้วย**ข้อความและไอคอน ไม่ใช้สีอย่างเดียว**; ใช้ได้ทั้งโหมดสว่าง/มืดตามระบบ; รองรับหน้าจอแคบ (≥ 390px) โดยตารางเลื่อนแนวนอนภายในกล่องไม่ทำให้หน้าเลื่อน
5. เวลาแสดงเป็น UTC ตามสัญญา มีตัวสลับแสดงเวลาท้องถิ่น (Asia/Bangkok) `[เลือก]`
6. กล่องโปรเซสต้องระบุว่า **"แสดงผลเท่านั้น ไม่ได้ใช้ตัดสิน"** เพื่อไม่ให้ผู้วิเคราะห์เข้าใจผิดว่าโมเดลดูโปรเซส
7. ต้องแสดงสถานะว่างและข้อผิดพลาดชัดเจน (ไม่มี alert, server ไม่ตอบ, ถูกล็อกเอาต์) ไม่ปล่อยหน้าว่าง
8. ล็อกอินต้องไม่เก็บรหัสผ่านใน localStorage; ใช้ session cookie ที่ server ตั้ง (HttpOnly, SameSite) การตั้ง cookie และ header ความปลอดภัย (เช่น `Content-Security-Policy: default-src 'self'`) เป็นหน้าที่ของ server — ถ้าขาดให้ยื่น CR

## 5. งานตามลำดับ

| ขั้น | งาน | เสร็จเมื่อ |
|---|---|---|
| UI-1 | เซิร์ฟเวอร์จำลอง API จาก `contract/fixtures/api/*.json` (เขียนใน `dashboard/mock/`) เพื่อพัฒนาโดยไม่รอ server | หน้าอ่านข้อมูลจากของจำลองได้ |
| UI-2 | Alerts + Alert detail + triage | ตัวกรองและการแบ่งหน้า (cursor) ทำงาน |
| UI-3 | Overview + Agents + Model | แสดงสถานะเงียบ/ออนไลน์ถูกต้องจาก fixture |
| UI-4 | login/logout, จัดการ session หมดอายุ, สถานะว่าง/ผิดพลาด | ถูกส่งกลับหน้า login เมื่อ 401 |
| UI-5 | ทดสอบ XSS และภาพหน้าจอ: fixture ที่ qname/ชื่อโปรเซส/หมายเหตุมี `<img src=x onerror=...>` และ `"><script>` ต้องแสดงเป็นข้อความ | ไม่มีสคริปต์ทำงาน; ถ่ายภาพที่ 1280px และ 390px |
| UI-6 | `[เลือก]` มุมมอง incident, Audit, ส่งออก CSV | |

## 6. เกณฑ์ผ่าน

- [ ] ทุกหน้าทำงานกับ fixture จำลองและกับ server จริง (เมื่อ server พร้อม) โดยไม่แก้โค้ดหน้า
- [ ] ทดสอบ XSS ผ่าน (S11): มีเทสต์อัตโนมัติด้วยเบราว์เซอร์ headless และตรวจว่าไม่มีสคริปต์ทำงานและ DOM ไม่มี element ที่ฉีดเข้ามา
- [ ] ไม่มีคำขอไปยังโฮสต์นอก origin เดียวกัน (ตรวจรายการคำขอเครือข่ายในเทสต์)
- [ ] เปิดหน้าโดยไม่ล็อกอินถูกปฏิเสธ (S14)
- [ ] ภาพหน้าจอที่ 390px ไม่มีหน้าเลื่อนแนวนอน
- [ ] ผู้ใช้ที่ไม่รู้เรื่อง ML อ่านแล้วตอบได้ว่า "ใคร ทำอะไร เมื่อไร ทำไมจึงน่าสงสัย" จาก alert detail (ให้เพื่อนอีกคนลองอ่านโดยไม่อธิบาย)

## 7. Prompt สำหรับผู้ช่วยย่อยบทบาทนี้

```text
ROLE: dashboard.

Read in this order: CLAUDE.md (Master Prompt + ADDENDUM v3), docs/01_contract.md (sections 0, 5, 6, 11, 12), docs/plan_latest.md (section 7.3, 7.6 and the STEP 12 prompt), then docs/05_dashboard.md.

You may edit ONLY: dashboard/. Contract, server or CSP/cookie changes go through docs/contract_change_requests/.

Build the security-analyst dashboard in the stages UI-1 ... UI-6 of docs/05_dashboard.md, ONE stage per run, then give the mandatory final report and STOP.

Stack: plain HTML, CSS and vanilla JavaScript (no framework, no build step, no CDN, no external fonts or images, no network calls outside the same origin). If you need charts, draw SVG yourself or vendor one small library inside dashboard/static/vendor/ and say which one and its license. Develop against a mock API in dashboard/mock/ that serves the fixtures in contract/fixtures/api/ (create fixtures ONLY if missing and mark them as contract-owned proposals via a CR).

Security rules (non-negotiable): every value that originates from agents (qname, process name/path/GUID, triage note) is attacker-controlled; render with textContent/createTextNode only, never innerHTML/insertAdjacentHTML/document.write/eval; qnames are shown defanged and are never links; no secrets in localStorage/sessionStorage; handle 401 by returning to login; the process box is labelled "display only, not used for the verdict".
Design: severity is shown by text plus icon, not color alone; works in light and dark mode; works at 390px width without horizontal page scroll; clear empty/error/loading states; UTC times.
Testing: write a headless-browser test (Playwright is installed in the workspace) that loads a fixture alert whose qname, process name, path and note contain script/HTML payloads and asserts nothing executes and the payload appears as text; assert no requests leave the origin; take screenshots at 1280px and 390px and look at them yourself before reporting. You run in a cloud workspace; say clearly that testing against the real server is still pending.

Final report format: Built / How to run / Tests actually run with output / Assumptions / Not verified / Contract change requests / What the humans must check themselves.
```
