# DNS Exfiltration Detection Agent: แผนโครงงานฉบับ Endpoint Agent + Machine Learning (Random Forest) + ชุด Prompt สำหรับให้ AI ช่วยสร้างเครื่องมือ

> **ชื่อโครงงาน (ชั่วคราว):** ตัวแทนตรวจจับ (Endpoint Agent) สำหรับการแอบส่งข้อมูลออกทาง DNS ด้วยโมเดล Random Forest ที่เทรนจากชุดข้อมูลสาธารณะ และการประเมินด้วยชุดทดสอบที่มีกรณีหลอก
> *An Endpoint Agent for Detecting DNS-Based Data Exfiltration Using a Random Forest Model Trained on a Public Dataset and Evaluated with a Trap-Based Benchmark*
>
> **สถานะ:** ฉบับ ML (v2) ปรับตามคำแนะนำล่าสุดของอาจารย์: ใช้ AI (machine learning) เทรนจาก dataset มาวิเคราะห์ และใช้ข้อมูลโปรเซสเพื่อ**แสดงแหล่งที่มา**เท่านั้น ไม่ใช้ตัดสิน
> ฉบับก่อนหน้าเป็นแบบกฎล้วน (ไม่ใช้ ML) ส่วนที่ยังใช้ได้ถูกรวมไว้ในฉบับนี้แล้ว เช่น กฎ entropy + ความยาวกลายเป็น baseline B-rule
>
> **เครื่องหมาย:** `[กำหนด]` = ตกลงกับอาจารย์ / `[เลือก]` = ทีมตัดสินใจเอง / `[ตรวจสอบ]` = ต้องค้นหรือทดลองยืนยันก่อนใช้หรืออ้างอิง
>
> **เอกสารนี้มี 2 ส่วน**
> - **ส่วน A (ข้อ 1–18):** แผนโครงงานละเอียด
> - **ส่วน B (ข้อ 19–24):** ชุด prompt สำหรับให้ AI (เช่น Claude Code) ลงมือสร้าง agent, server, ไปป์ไลน์เทรนโมเดล และตัวประเมินผล ทีละขั้น

---

# ส่วน A: แผนโครงงาน

## 1. ที่มาและปัญหา

DNS เป็นโปรโตคอลที่เกือบทุกเครือข่ายต้องเปิดให้ผ่าน ผู้โจมตีที่เข้าถึงเครื่องได้แล้วจึงแอบส่งข้อมูลออกโดยฝังไว้ในชื่อ subdomain (เช่น `<ข้อมูลที่แปลงรูปแล้ว>.attacker.example`) ชื่อพวกนี้ดูมั่วคล้ายกับชื่อที่ระบบถูกกฎหมายสร้างอัตโนมัติ (CDN, บริการ antivirus ฯลฯ) การเขียนกฎแยกสองแบบนี้ด้วยมือทำได้ยาก จึงใช้ **machine learning เรียนรู้รูปแบบจากชุดข้อมูลที่มีป้ายกำกับ**

**แนวทางของโครงงาน:**
1. สร้าง **endpoint agent** บน Windows คอยจับเหตุการณ์ DNS ทุกครั้งพร้อมข้อมูลโปรเซส แล้วส่งไปยัง **server กลาง**
2. เทรน **โมเดล Random Forest** จากชุดข้อมูลสาธารณะ (GraphTunnel / DNS-Tunnel-Datasets; เปลี่ยนจาก CIC-Bell-DNS-EXF-2021 เมื่อ 2026-12-07 `[แจ้งอาจารย์]`) โดยใช้เฉพาะ feature ที่คำนวณได้ทั้งจาก dataset และจากข้อมูลที่ agent เก็บได้
3. server ใช้โมเดลทำนายว่า query น่าจะเป็นการแอบส่งข้อมูลหรือไม่ แล้วแสดงการแจ้งเตือน**พร้อมบอกว่ามาจากโปรเซสไหน** (เพื่อให้ผู้ดูแลตามต่อได้)
4. ประเมินผลทั้งบน dataset และบน**ฉากทดสอบใน lab ที่มีกรณีหลอก** เพื่อดูว่าโมเดลที่เทรนจากข้อมูลเครือข่ายยังใช้ได้กับข้อมูลจาก endpoint จริงหรือไม่

**จุดยืน:**
- ใช้ **ML แบบคลาสสิก (Random Forest)** เป็นโมเดลหลัก ไม่ใช้ LLM และไม่ใช้ deep learning เป็นตัวหลัก (deep learning เป็นงานเสริมได้ถ้ามีเวลา)
- **ข้อมูลโปรเซสใช้แสดงผลเท่านั้น** ไม่ใช้เป็น feature ของโมเดล เพราะ dataset สาธารณะเก็บจากเครือข่ายจึงไม่มีข้อมูลโปรเซสให้เทรน
- ความมีคุณค่าอยู่ที่การเลือก feature ที่ใช้ได้จริงฝั่ง endpoint, การแบ่งข้อมูลที่ไม่รั่ว, การเทียบกับ baseline และการรายงานข้อจำกัดอย่างซื่อตรง (โดยเฉพาะเมื่อโมเดลถูกย้ายจาก dataset มาใช้ใน lab)

## 2. ทิศทางจากอาจารย์ และสิ่งที่ยังรอยืนยัน

**ที่อาจารย์แนะนำ (สรุปจากข้อความที่ถอดจากเสียง ซึ่งมีคำเพี้ยน และจากการคุยล่าสุด):**
1. การวิเคราะห์แพ็กเก็ตที่บันทึกไว้อย่างเดียวใช้ไม่พอ ควรทำเป็น agent ฝังอยู่ในระบบ Windows คอยจับเหตุการณ์ที่มีการเรียก DNS
2. เมื่อมีการเรียก DNS ให้ส่งไปตรวจที่ server ว่าเป็นข้อมูลที่ถูกแปลงรูปแล้วส่งออกหรือไม่
3. ชื่อโดเมนที่ดูมั่วอาจมาจากระบบใหญ่ที่สร้างอัตโนมัติและไม่อันตราย ถ้าโดเมนนั้นได้รับการยืนยันว่าน่าเชื่อถือก็ถือว่าปกติ
4. ใช้ Python ได้ ให้ศึกษาสถาปัตยกรรม client-server และปรึกษารุ่นพี่ที่เคยทำ agent
5. "agent" หมายถึง **endpoint agent** ไม่ใช่ AI agent
6. **(ล่าสุด)** ให้ใช้ **AI (machine learning) ที่เทรนจาก dataset** มาวิเคราะห์ ทีมเลือก **Random Forest**
7. **(ล่าสุด)** dataset ไม่มีข้อมูลโปรเซส จึง**ดึงข้อมูลโปรเซสมาแสดงว่าแหล่งที่มาจากไหน** แต่ไม่ตรวจถึงขั้นโปรเซส

8. **(27 ธ.ค. 2026)** ใช้กฎพฤติกรรมก่อนแล้วใช้โมเดลเสริม, agent อ่าน Event ID 3 และ 1, เก็บ command line ทั้งหมด, ถามซ้ำเฉพาะกรณี bypass ดู [behaviour_and_bypass_plan.md](behaviour_and_bypass_plan.md)

**ที่ต้องถามอาจารย์ให้ชัด `[กำหนด]`**
- ใช้ dataset ตัวไหน (ทีมเลือก GraphTunnel / DNS-Tunnel-Datasets แทน CIC-Bell-DNS-EXF-2021 ที่เคยตกลงไว้ ต้องแจ้งอาจารย์) และใช้ข้อมูลจาก lab เทรนเพิ่มได้หรือไม่ (แผนนี้เสนอ**ไม่**ใช้ lab เทรน เพื่อวัดการย้ายโมเดลได้ซื่อตรง ดูข้อ 7.5)
- ยังต้องมี **allowlist โดเมนน่าเชื่อถือ** (ข้อ 3 ด้านบน) หรือไม่ แผนนี้ใช้เป็นตัวกรองหลังโมเดล (post-filter) และทดลองแบบมี/ไม่มี
- ต้องมีตัวเทียบ (baseline) อะไรบ้าง แผนนี้เสนอ: กฎ entropy+ความยาว, Logistic Regression, XGBoost/LightGBM
- ผลงานต้องมีหน้าจอแสดงผลด้วยหรือไม่ หรือ API + CLI ก็พอ
- เกณฑ์ให้คะแนนเน้นผลวิจัยหรือระบบที่ทำงานได้

## 3. คำถามวิจัย

| # | คำถามวิจัย | สิ่งที่วัด |
|---|---|---|
| RQ1 | Random Forest ที่ใช้เฉพาะ feature ที่ endpoint เก็บได้ (ชื่อโดเมน + พฤติกรรมในช่วงเวลา) แยกการแอบส่งข้อมูลออกจากทราฟฟิกปกติใน dataset ได้ดีเพียงใด | precision, recall, F1, PR-AUC บนชุด test ของ dataset ที่แบ่งตามโดเมน |
| RQ2 | Random Forest ดีกว่าตัวเทียบ (กฎ entropy, Logistic Regression, XGBoost/LightGBM) หรือไม่ และ feature กลุ่มไหนสำคัญ | เทียบตัวชี้วัด, ablation กลุ่ม feature, feature importance |
| RQ3 | โมเดลที่เทรนจาก dataset ใช้ได้กับข้อมูลจาก agent ใน lab แค่ไหน (โดยไม่เทรนใหม่) ทั้งกรณีหลอก การส่งช้า และการใช้โดเมนใน allowlist | recall ตามอัตราส่ง, FPR แยกตามฉากหลอก, ผลของ allowlist post-filter |
| RQ4 | agent และ server มีความน่าเชื่อถือและภาระเท่าใด | event loss, CPU/RAM ของ agent, ความหน่วงตั้งแต่เกิด query ถึงได้ผลทำนาย |

**สมมติฐานที่ทดสอบ (ผลอาจตรงข้ามได้ ซึ่งเขียนลงเล่มได้):**
- H1: RF ได้ผลสูงบนชุด test ของ dataset แต่ลดลงเมื่อใช้กับข้อมูลใน lab (domain shift)
- H2: ผลบวกลวงใน lab มาจากชื่อ CDN และระบบที่สร้าง subdomain อัตโนมัติ (B1, B4) เป็นหลัก allowlist ช่วยลดได้ แต่ทำให้พลาดการโจมตีผ่านโดเมนที่ไว้ใจ (A3)
- H3: การส่งแบบช้ามาก (low-and-slow) ทำให้ feature ตามช่วงเวลาอ่อนลง แต่ feature จากชื่อยังจับได้ถ้าชื่อยังดูเหมือนข้อมูลที่แปลงรูป

> ไม่ใช้คำว่า "อย่างมีนัยสำคัญ" ยกเว้นทดสอบทางสถิติจริง

## 4. ขอบเขต

**ทำ**
- Agent บน Windows (VM) เก็บเหตุการณ์ DNS พร้อมข้อมูลโปรเซส ส่งไป server
- **ไปป์ไลน์ ML ออฟไลน์:** โหลด dataset → สกัด feature → แบ่งข้อมูล → เทรน Random Forest และตัวเทียบ → บันทึกไฟล์โมเดลพร้อม model card
- Server รับ/เก็บข้อมูล สกัด feature ด้วย**โค้ดชุดเดียวกับตอนเทรน** ทำนายด้วยโมเดล แสดงผลการแจ้งเตือน**พร้อมข้อมูลโปรเซส** (ขั้นต่ำคือ API + ตาราง/CLI)
- allowlist โดเมนน่าเชื่อถือเป็นตัวกรองหลังโมเดล (ทดลองแบบเปิด/ปิด)
- ชุดฉากทดสอบใน lab + ground truth + ตัวประเมินที่เล่นซ้ำ (replay) ได้
- วัดภาระและความน่าเชื่อถือของ agent และเวลาทำนายของ server

**ไม่ทำ (งานต่อยอด)**
- LLM ทุกชนิด; deep learning เป็นตัวหลัก (char-CNN/LSTM ทำเป็นการทดลองเสริมได้ ข้อ 10 X7)
- **ใช้ข้อมูลโปรเซสเป็น feature ของโมเดล** (ไม่มีใน dataset; ระบุเป็นงานต่อยอด)
- การเทรนโมเดลแบบออนไลน์/ต่อเนื่องบน server
- การตอบโต้อัตโนมัติ (สั่งปิดโปรเซส, บล็อกโดเมน) เสี่ยงปิดผิดตัวและขยายงานมาก
- การเรียกบริการภายนอก (ตรวจใบรับรอง TLS, threat intelligence) ขัดกับ lab ที่แยกขาด
- DNS over HTTPS/TLS, tamper protection, การติดตั้งเป็น Windows service เต็มรูปแบบ `[เลือก]`
- การแจ้งเตือนเข้ามือถือ, dashboard ซับซ้อน, การกู้ข้อมูลที่ถูกส่งออก

## 5. สถาปัตยกรรม

```
 ออฟไลน์ (เครื่องโฮสต์หรือ Kali)
 ┌─────────────────────────────────────────────────────────────────────────┐
 │ Public dataset ──► loader ──► feature extractor (features/) ──► split   │
 │                                         │                     (กลุ่มตามโดเมน)
 │                                         ▼                               │
 │                          train RF + baselines ──► model.joblib + model card
 └─────────────────────────────────────────────────────────────┬───────────┘
                                                               │ คัดลอกไฟล์โมเดล (ตรึงเวอร์ชัน + hash)
 Windows VM (เหยื่อ + agent)                        Kali VM (server + DNS lab)
 ┌──────────────────────────────┐                  ┌─────────────────────────────────┐
 │ ตัวสร้างทราฟฟิก (sim)         │                  │ DNS resolver + authoritative    │
 │ แอปจริง (เบราว์เซอร์ ฯลฯ)    │ ──DNS query────► │ (โซน .test, ตอบเฉพาะใน lab)     │
 │         │                    │                  │                                 │
 │   Sysmon (Event ID 22)       │                  │ Detection Server (FastAPI)      │
 │         │                    │                  │  ├─ ingestion API (JSON)        │
 │   Agent (Python)             │ ──HTTP/JSON────► │  ├─ SQLite (events, alerts)     │
 │   collect→normalize→spool→   │   batch + retry  │  ├─ features/ (โค้ดเดียวกับตอนเทรน)
 │   send                       │                  │  ├─ detection: RF predict       │
 │                              │                  │  │   + allowlist + verdict      │
 └──────────────────────────────┘                  │  └─ alert view (แสดงโปรเซส)     │
        เครือข่าย Host-only (ไม่มีทางออกอินเทอร์เน็ต)  └─────────────────────────────────┘

 offline: events.jsonl + sessions.yaml ──► replay harness ──► detection (โมเดลตัวเดียวกัน) ──► metrics
```

**หลักการออกแบบ**
1. **feature extractor เป็นโค้ดชุดเดียว (`features/`)** ใช้ทั้งตอนเทรน ตอน server ทำนาย และใน replay ป้องกันปัญหา "train/serve skew" (feature ตอนเทรนกับตอนใช้คำนวณไม่เหมือนกัน ทำให้โมเดลพังเงียบๆ)
2. **detection เป็นไลบรารีล้วน (ไม่มี I/O ระหว่างทำนาย)** โหลดโมเดลครั้งเดียว ทำนายแบบ deterministic ใช้ทั้งใน server และ replay ผลการประเมินจึงเหมือนที่ server ทำจริง
3. **Agent ไม่ตัดสินใจเอง** ทำหน้าที่เก็บ ทำให้เป็นรูปแบบมาตรฐาน และส่ง
4. **ข้อมูลโปรเซสเดินผ่านระบบไปถึงการแจ้งเตือน** แต่ไม่เข้าโมเดล
5. **ทุก event ถูกเก็บเป็น JSONL** ที่ agent ด้วย (spool) เพื่อเล่นซ้ำและกันข้อมูลหายถ้า server ล่ม
6. **ไฟล์โมเดลมีเวอร์ชันและ hash** ทุกการแจ้งเตือนบันทึกว่าใช้โมเดลเวอร์ชันไหน
7. **Server และ agent สื่อสารผ่านสัญญา JSON ที่ตรึงเวอร์ชัน** (ข้อ 6) สองคนในทีมทำงานแยกกันได้

## 6. สัญญาข้อมูลระหว่าง agent และ server

ตัวอย่าง event (ค่าทั้งหมดสมมติ ใช้โดเมน `.test` ใน lab เท่านั้น):

```json
{
  "schema_version": "1.0",
  "event_id": "3f2b9c1e-0000-4000-8000-000000000001",
  "agent_id": "win-vm-01",
  "ts_utc": "2026-11-27T10:15:30.123Z",
  "source": "sysmon_eid22",
  "process": {
    "pid": 4512,
    "guid": "{00000000-0000-0000-0000-000000000000}",
    "image_path": "C:\\Users\\Public\\Documents\\helper.exe",
    "name": "helper.exe"
  },
  "dns": {
    "qname": "mfrggzdfmztwq2lk.exfil-lab.test",
    "qtype": null,
    "status": "0"
  }
}
```

**ข้อกำหนดของสัญญา**
- ตรึง `schema_version` และมี validator ฝั่ง server (ปฏิเสธข้อมูลผิดรูปแบบ พร้อมเหตุผล)
- `event_id` ไม่ซ้ำ (server ใช้กัน event ซ้ำเวลา agent ส่งซ้ำหลังเครือข่ายสะดุด)
- เวลาเป็น UTC เสมอ; ระวังนาฬิกาของ VM เพี้ยน (ใช้เวลาจาก event ไม่ใช่เวลาที่ server รับ)
- **ส่วน `process` ใช้เพื่อแสดงแหล่งที่มาในการแจ้งเตือนเท่านั้น** ไม่ถูกส่งเข้าโมเดล
- **เก็บน้อยที่สุดเท่าที่จำเป็น:** ไม่ส่งผลลัพธ์คำตอบ DNS (`QueryResults`) โดยปริยาย, ไม่ส่งชื่อผู้ใช้จริง (ถ้าจะใช้ให้ทำ pseudonym), ไม่อ่านเนื้อไฟล์/คีย์บอร์ด/หน้าจอ
- **ข้อควรระวัง `[ตรวจสอบ]`:** event ของ Sysmon ID 22 ตามที่ผมจำได้ไม่มีชนิด record (qtype) และขนาดคำตอบ **จึงห้ามใช้สองอย่างนี้เป็น feature ของโมเดล** แม้ dataset จะมีก็ตาม (ข้อ 7.1)

## 7. Feature และโมเดล (หัวใจของงาน)

> **ทีมต้องเข้าใจและอธิบายทุก feature เองได้** ส่วนนี้เป็นจุดตั้งต้น ต้องปรับหลังจากดูโครงสร้างจริงของ dataset `[ตรวจสอบ]`

### 7.1 กฎเหล็ก: ใช้เฉพาะ feature ที่หาได้ทั้งสองฝั่ง

โมเดลเทรนจาก dataset (ข้อมูลเครือข่าย) แต่ตอนใช้งานรับข้อมูลจาก Sysmon (ข้อมูล endpoint) feature ทุกตัวจึงต้อง**คำนวณได้จากทั้งสองแหล่งด้วยความหมายเดียวกัน**

| กลุ่ม | feature (ตัวอย่าง) | ใช้ได้ไหม |
|---|---|---|
| **F1 ชื่อ (lexical) ต่อ query** | ความยาว qname, ความยาว subdomain, จำนวน label, ความยาว label ยาวสุด, Shannon entropy ของ subdomain, สัดส่วนตัวเลข, สัดส่วนสระ/พยัญชนะ, จำนวนอักขระไม่ซ้ำ, ความยาวช่วงพยัญชนะติดกันยาวสุด, ตรงกับชุดอักขระ hex/base32/base64 หรือไม่ | **ใช้ได้** (ได้จาก qname อย่างเดียว) |
| **F2 พฤติกรรมในหน้าต่างเวลา** ต่อ (agent_id, registered_domain) | จำนวน subdomain ไม่ซ้ำ, จำนวน query, ผลรวมความยาว subdomain (ปริมาณข้อมูลโดยประมาณ), ค่าเฉลี่ย/ส่วนเบี่ยงเบนของช่วงห่างระหว่าง query, สัดส่วนชื่อซ้ำ | **ใช้ได้ถ้า** dataset มีเวลาของแต่ละ query และระบุเครื่องต้นทางได้ `[ตรวจสอบ]` |
| ห้ามใช้ | qtype, ขนาดคำตอบ, TTL, ขนาดแพ็กเก็ต, IP ปลายทาง, ข้อมูลใน response | **ห้าม** agent ไม่มีข้อมูลนี้ |
| ห้ามใช้ | ข้อมูลโปรเซส (พาธ, ชื่อ, PID) | **ห้ามเข้าโมเดล** (dataset ไม่มี) ใช้แสดงผลเท่านั้น |

- normalize ชื่อให้เหมือนกันทั้งสองฝั่ง: ตัวพิมพ์เล็ก, ตัดจุดท้าย, แยก registered domain ด้วยกฎเดียวกัน (public suffix list แบบออฟไลน์ + กฎสำหรับ `.test`)
- ฟีเจอร์แบบ F2 ใน dataset ต้องจัดกลุ่มตาม "เครื่องต้นทาง" ส่วนใน lab จัดกลุ่มตาม `agent_id` ต้องเขียนใน `docs/decisions.md` ว่าเทียบกันอย่างไร

### 7.2 หน่วยที่โมเดลจำแนก `[เลือก หลังดู dataset]`

| ตัวเลือก | ข้อดี | ข้อเสีย |
|---|---|---|
| **M1: ต่อ query** (ใช้ F1) | ง่าย, ตรงกับ dataset ส่วนใหญ่ที่ติดป้ายระดับ query, ทำนายได้ทันที | ไม่เห็นพฤติกรรมรวม; ชื่อ CDN เดี่ยวๆ อาจถูกจับผิด |
| **M2: ต่อหน้าต่างเวลา** (ใช้ F2 + สถิติของ F1 ในหน้าต่าง เช่นค่าเฉลี่ย/สูงสุด entropy) | เห็นพฤติกรรม, ลดผลบวกลวงจากชื่อเดี่ยว | ต้องรอครบหน้าต่าง, ต้องสร้างหน้าต่างจาก dataset ได้ |

**แผนเริ่มต้น:** ทำ M1 ก่อน (เป็นโมเดลหลักที่ส่งมอบแน่นอน) แล้วทำ M2 เป็นการทดลองเปรียบเทียบ (X2) ถ้า dataset รองรับ

### 7.3 โมเดล

- **โมเดลหลัก: Random Forest** (scikit-learn `RandomForestClassifier`)
  - เหตุผล: เหมาะกับ feature แบบตาราง, เทรนเร็ว, ไม่ต้องปรับมาก, บอก feature importance ได้, ทำนายเร็วพอสำหรับ server แบบ real-time, นักศึกษาอธิบายได้
  - ไฮเปอร์พารามิเตอร์ที่ปรับ (บนชุด validation ด้วย cross-validation แบบแบ่งกลุ่มตามโดเมน): `n_estimators`, `max_depth`, `min_samples_leaf`, `max_features`, `class_weight` (`balanced` ถ้าข้อมูลไม่สมดุล)
  - ตรึง `random_state` ทุกครั้ง
- **ตัวเทียบ (baselines)**
  - **B-rule:** กฎ entropy + ความยาว subdomain (จากแผนฉบับกฎเดิม) เกณฑ์เลือกจาก validation
  - **B-LR:** Logistic Regression (feature ชุดเดียวกัน, scale ก่อน)
  - **B-GBM:** XGBoost หรือ LightGBM `[เลือก]`
- **จากความน่าจะเป็นสู่ระดับการแจ้งเตือน** (ค่าเกณฑ์เลือกจาก validation แล้วตรึง)
  - **HIGH:** P(exfil) ≥ t_high และโดเมนไม่อยู่ใน allowlist
  - **MEDIUM:** t_med ≤ P(exfil) < t_high และโดเมนไม่อยู่ใน allowlist
  - **INFO (ไม่แจ้งเตือน เก็บ log):** P(exfil) ≥ t_med แต่โดเมนอยู่ใน allowlist
  - นอกนั้นไม่แจ้งเตือน
  - วิธีเลือกเกณฑ์ `[กำหนด]`: เช่นเลือก t_med ให้ FPR บน validation ≤ 1% และ t_high ให้ precision บน validation ≥ 0.95
- **การอธิบายผล:** ทุกการแจ้งเตือนแนบ (1) ความน่าจะเป็น, (2) ค่าจริงของ feature สำคัญ 5 อันดับตาม feature importance ของโมเดล, (3) ข้อมูลโปรเซส, (4) เวอร์ชัน/hash ของโมเดล; (ถ้าทำได้ `[เลือก]`) ค่า SHAP ต่อการแจ้งเตือน

### 7.4 ความน่าเชื่อถือของโดเมน (allowlist)

| วิธี | ข้อดี | ข้อเสีย / ข้อจำกัด |
|---|---|---|
| **allowlist ออฟไลน์** (ไฟล์รายชื่อที่โหลดไว้ล่วงหน้า เช่นโดเมนยอดนิยมจากรายชื่อวิจัยอย่าง Tranco `[ตรวจสอบ]` + โซนที่กำหนดใน lab) | ใช้ใน lab แยกขาดได้ ทำซ้ำได้ **(แผนนี้เลือก)** | ผู้โจมตีใช้ subdomain ของบริการที่ให้คนอื่นสร้างได้ (เช่นโฮสติ้งร่วม) ต้องจัดการ shared-hosting suffix `[ตรวจสอบ]` |
| ตรวจใบรับรอง TLS ของโดเมน | ตรงกับแนวคิด "ถูกรับรอง" | ต้องเชื่อมต่อออกไปหาโดเมน ขัดกับ lab แยกขาด **ไม่ใช้** |
| บริการชื่อเสียง/threat intel ภายนอก | ข้อมูลทันสมัย | ต้องออกเน็ต ไม่ใช้ใน lab; เป็นงานต่อยอด |

- allowlist **ไม่ใช่ feature ของโมเดล** แต่เป็นตัวกรองหลังทำนาย เพื่อให้แยกวัดผลได้ว่าโมเดลเก่งเองเท่าไร และ allowlist ช่วยเท่าไร (X5)

### 7.5 ข้อกำหนดเพื่อความซื่อตรงของการประเมิน

1. **แบ่ง train/validation/test ของ dataset แบบกลุ่มตาม registered domain** (หรือตามไฟล์บันทึก/เซสชันถ้า dataset มี) ไม่สุ่มทีละแถว ไม่งั้นชื่อจากโดเมนเดียวกันอยู่ทั้งสองฝั่งแล้วคะแนนสูงเกินจริง
2. **ลบแถวซ้ำก่อนแบ่ง** และตรวจว่าไม่มี qname เดียวกันอยู่ทั้ง train และ test
3. **ชุด test ของ dataset ใช้ครั้งเดียวตอนท้าย** ปรับไฮเปอร์พารามิเตอร์และเกณฑ์จาก validation เท่านั้น
4. **ไม่ใช้ข้อมูลจาก lab เทรนโมเดล** (เว้นแต่อาจารย์กำหนด) ฉากใน lab แบ่งเป็น dev/test: ฉาก dev ใช้ตรวจว่าระบบทำงาน ฉาก test ใช้วัดผลหลังตรึงโมเดลและเกณฑ์แล้ว
5. **ต้องมีกรณีที่ allowlist ไม่ช่วย** (A3, B4) ไม่งั้นผลดูดีเกินจริง
6. **รายงานข้อจำกัด** ตรงๆ: domain shift ระหว่าง dataset กับ lab, ผู้โจมตีใช้โดเมนที่ไว้ใจ, การแปลงข้อมูลให้ดูเหมือนคำปกติ (ระดับแนวคิด ไม่ลงวิธีหลบเลี่ยง)

### 7.6 ข้อมูลโปรเซส: ใช้แสดงผลเท่านั้น

- การแจ้งเตือนแสดง: ชื่อโปรเซส, พาธ, PID, ProcessGuid (ถ้ามี) เพื่อให้ผู้ดูแลรู้ว่าต้องไปตรวจโปรแกรมไหน
- ไม่ใช้ในการตัดสินเพราะ dataset ไม่มีข้อมูลนี้ จึงเทรนไม่ได้
- ยังต้องเก็บให้**ถูกต้อง** (ใช้ ProcessGuid กัน PID ซ้ำ) เพราะเป็นส่วนที่ทำให้ endpoint agent มีประโยชน์กว่าการดูเครือข่ายอย่างเดียว และวัดความถูกต้องได้ใน lab (การแจ้งเตือนระบุโปรเซสตรงกับ ground truth หรือไม่)
- งานต่อยอด: ใช้ข้อมูลโปรเซสเป็น feature เมื่อมีชุดข้อมูล endpoint ที่ติดป้ายแล้ว

## 8. Lab

### 8.1 โครงสร้างเครือข่าย
- **VM สองเครื่องบนเครือข่าย Host-only** (ไม่มีทางออกอินเทอร์เน็ต): `Windows VM` (เหยื่อ + agent) และ `Kali VM` (DNS resolver, authoritative server, detection server)
- ตั้ง DNS ของ Windows VM ให้ชี้ไป Kali VM เท่านั้น
- ใช้ชื่อโดเมน `.test` สำหรับทุกอย่างที่ผู้โจมตีควบคุม
- **resolver แบบ catch-all:** ชื่อที่ไม่รู้จักตอบด้วย IP ใน lab หรือ NXDOMAIN (กำหนดได้) จึงดูทราฟฟิกจากแอปจริงใน Windows VM ได้โดยไม่ออกเน็ตจริง
- ผูกบริการ DNS กับอินเทอร์เฟซ lab เท่านั้น ไม่เปิด open resolver
- รันสคริปต์ตรวจ isolation ทุกครั้งก่อนสร้างทราฟฟิกโจมตี

### 8.2 เตรียม Windows VM และ Kali VM
ดูรายละเอียดใน `lab_setup_guide_vmware_kali_windows.md` สรุปสั้น:
1. หา ISO Windows ที่ใช้ได้ถูกลิขสิทธิ์ `[ตรวจสอบ]`
2. สร้าง VM (ประมาณ 2–4 vCPU, 4–6 GB RAM, ดิสก์ 60 GB) ติดตั้ง VMware Tools
3. **ช่วงติดตั้งใช้ NAT:** ติดตั้ง Python, Sysmon, ไลบรารี, แอปสำหรับทราฟฟิกปกติ
4. ติดตั้ง Sysmon และตรวจว่า Event ID 22 ถูกบันทึก `[ตรวจสอบ]`; ทางสำรองคือเหตุการณ์ DNS Client ของ Windows (ETW) `[ตรวจสอบ]`
5. Kali VM: clone, ติดตั้งไลบรารีฝั่ง server **รวมถึง scikit-learn/joblib ตอน NAT**, Host-only ตอนทดลอง

### 8.3 ที่เทรนโมเดล `[เลือก]`
- เทรนบน**เครื่องโฮสต์** (ทรัพยากรมากกว่า, ไม่ต้องเอา dataset เข้า VM) หรือบน Kali VM ก็ได้
- ผลลัพธ์ที่ส่งเข้า Kali มีแค่ไฟล์โมเดล + model card + hash ซึ่งเป็นไฟล์เล็ก
- ทุกเครื่องที่รันโค้ด feature/โมเดลต้องใช้**เวอร์ชัน scikit-learn เดียวกัน** (ไฟล์ joblib ข้ามเวอร์ชันอาจโหลดไม่ได้หรือให้ผลต่าง)

### 8.4 สิ่งที่ต้องตรวจก่อนเชื่อข้อมูล `[ตรวจสอบ]`
- Windows DNS cache ทำให้ query ซ้ำบางครั้งไม่ถึง resolver; Sysmon บันทึกกรณีนี้อย่างไร (กระทบ feature "สัดส่วนชื่อซ้ำ")
- PID ถูกใช้ซ้ำหลังโปรเซสจบ (ใช้ ProcessGuid จาก Sysmon เป็นหลักถ้ามี)
- ข้อมูลที่ agent เก็บได้ครบเทียบกับที่ resolver ใน lab ได้รับจริง (event loss ใน RQ4)
- รูปแบบ qname จาก Sysmon (ตัวพิมพ์, จุดท้าย) ตรงกับที่ feature extractor คาดไว้

## 9. ข้อมูล: dataset สาธารณะ และฉากทดสอบใน lab

### 9.1 Dataset สำหรับเทรน `[กำหนด]`
- ตัวเลือกหลัก: **GraphTunnel / DNS-Tunnel-Datasets** (PCAP, `data/raw/DNS-Tunnel-Datasets-main/`) `[ตรวจสอบ: การสกัด qname จาก PCAP, ป้ายกำกับตามโฟลเดอร์, มีเวลาต่อ query หรือไม่, เงื่อนไขการใช้งาน (ไม่มีไฟล์ LICENSE ขอแค่อ้างอิง)]` — เปลี่ยนจาก CIC-Bell-DNS-EXF-2021 เมื่อ 2026-12-07; CIC-Bell กลายเป็นตัวเลือกชุดเทียบสำหรับ X9
- **ขั้นแรกต้องเปิดดูไฟล์จริง** (รายการไฟล์, รูปแบบ, คอลัมน์, ตัวอย่างแถว) ก่อนตัดสินใจเรื่อง feature (prompt ขั้น 5)
- ถ้า dataset ให้มาแค่ feature ที่คำนวณไว้แล้ว (ไม่มี qname ดิบ) ต้องตรวจว่า feature เหล่านั้นคำนวณจากฝั่ง agent ได้เหมือนกันจริงหรือไม่ ถ้าไม่ได้ต้องใช้ข้อมูลดิบ (เช่น PCAP) มาสกัดเอง
- บันทึกจำนวนตัวอย่างแต่ละคลาส (ข้อมูลไม่สมดุลมีผลต่อการเลือกตัวชี้วัด)

### 9.2 ตัวสร้างทราฟฟิกใน lab (ใน Windows VM)
- **`exfil_sim` (เขียนเอง, Python):** ส่งข้อมูลจำลอง (สุ่ม/ข้อความทดสอบ) ที่แปลงรูปแล้ว (base32/hex/base64url, ตัด padding `=` ออกและใช้ตัวพิมพ์เล็กเพราะชื่อ DNS ใส่ `=` ไม่ได้) แบ่งเป็น subdomain ไปยัง authoritative server ใน lab ปรับได้: การแปลงรูป, ขนาด chunk, อัตราส่ง, jitter; ปฏิเสธโดเมนที่ไม่ใช่ `.test` และ resolver นอก lab
- เขียน **ground truth session** ทุกครั้งที่รัน: เวลาเริ่ม/จบ, PID, พาธโปรเซส, โดเมน, พารามิเตอร์

### 9.3 ฉากโจมตี
| รหัส | ฉาก | สิ่งที่ทดสอบ |
|---|---|---|
| A1 | สคริปต์ Python รันจากโฟลเดอร์ผู้ใช้ | การตรวจพื้นฐาน + แสดงโปรเซสถูกตัว |
| A2 | การแปลงรูปต่างกัน (base32 / hex / base64url) และขนาด chunk ต่างกัน | โมเดลจับได้ทุกแบบหรือเฉพาะแบบที่มีใน dataset |
| A3 | ส่งไปยังโซนที่ "ถูกจัดเป็นโดเมนน่าเชื่อถือ" ใน allowlist ของ lab | ข้อจำกัดของ allowlist (คาดว่าพลาดเมื่อเปิด allowlist) |
| A4 | อัตราส่งหลายระดับ: เร็ว/ปานกลาง/ช้า/ช้ามาก | RQ3 |

> **ไม่ทำ** การพรางตัวเพื่อหลบ antivirus หรือเครื่องมือตรวจจับจริง และไม่ออกแบบการโจมตีเพื่อหลอกโมเดล (adversarial) ในระดับลงมือ หาก antivirus ใน VM ลบหรือบล็อกตัวสร้างทราฟฟิก ให้ปรึกษาอาจารย์

### 9.4 ฉากปกติ (กรณีหลอก)
| รหัส | ฉาก | ทำไมเป็นกรณีหลอก |
|---|---|---|
| B1 | เบราว์เซอร์เปิดเว็บ/สตรีมมิ่ง (ผ่าน resolver catch-all) | ชื่อ CDN ยาวและสุ่ม |
| B2 | บริการ antivirus/ตัวอัปเดตของระบบ | ชื่อแบบ hash หรือยาวมาก |
| B3 | เครื่องมือนักพัฒนา (pip, git, สคริปต์ที่ถามหลายโดเมน) | ถามหลายชื่อถี่ๆ |
| B4 | **ระบบที่สร้าง subdomain อัตโนมัติในโดเมนที่ไม่อยู่ใน allowlist** (สคริปต์ที่ทีมเขียนเอง) | ผลบวกลวงที่คาดไว้ |
| B5 | การค้นหา TXT ที่ถูกต้อง (SPF/DKIM) | ชื่อแบบ `_dmarc`, `selector._domainkey` |
| B6 | ทราฟฟิกพื้นหลังของ Windows ที่ออกเน็ตไม่ได้ | โปรเซสระบบจำนวนมาก ชื่อหลากหลาย |
| B7 | heartbeat ที่ถูกกฎหมายถามชื่อเดิมสม่ำเสมอ | พฤติกรรมคล้าย beacon |

จำนวนเป้าหมาย `[กำหนด]`: ฉากโจมตีละ 3–5 รอบต่ออัตราส่ง, ฉากปกติละ 5 รอบ, และเก็บการใช้งานอิสระของ VM เป็นช่วงยาว (ชั่วโมง) แยกต่างหากเป็น "ทราฟฟิกพื้นหลังจริง"

### 9.5 รูปแบบ ground truth (`sessions.yaml`)
```yaml
- session_id: atk-0001
  kind: attack            # attack | benign
  scenario: A1
  tool: exfil_sim         # หรือ none
  split: dev              # dev | test  (ฉากใน lab ไม่ใช้เทรนโมเดล)
  agent_id: win-vm-01
  process: {pid: 4512, image_path: "C:\\Users\\student\\sim\\python.exe"}
  registered_domain: exfil-lab.test
  start_utc: "2026-11-27T10:15:00Z"
  end_utc: "2026-11-27T10:25:00Z"
  params: {encoding: base32, chunk_bytes: 30, rate_qps: 2.0, jitter: 0.2}
  rate_class: medium
  seed: 1234
```

## 10. ชุดทดลอง

> ใช้รหัส **X** สำหรับการทดลอง เพื่อไม่ให้สับสนกับรหัสอื่นในเอกสาร

| ID | ทดลอง | ตอบ RQ |
|---|---|---|
| X1 | RF เทียบ baseline (B-rule, B-LR, B-GBM) บนชุด test ของ dataset (แบ่งตามโดเมน) | RQ1, RQ2 |
| X2 | ablation กลุ่ม feature: F1 อย่างเดียว vs F1+F2 (M1 vs M2 ถ้าทำได้) และ feature importance | RQ2 |
| X3 | **ย้ายโมเดลมา lab:** โมเดลที่ตรึงแล้ว (ไม่เทรนใหม่) รันกับฉาก test ใน lab: recall ตามฉาก A, FPR ตามฉาก B1–B7 | RQ3 |
| X4 | กวาดอัตราส่ง (A4) ดู recall และเวลาจนแจ้งเตือน | RQ3 |
| X5 | allowlist post-filter เปิด/ปิด: ผลต่อ B1/B4 (ผลบวกลวง) และ A3 (ผลลบลวง) | RQ3, ข้อจำกัด |
| X6 | ความน่าเชื่อถือและภาระ: event loss ของ agent เทียบ resolver, CPU/RAM ของ agent, เวลาทำนายต่อ event และความหน่วงรวมถึงการแจ้งเตือน | RQ4 |
| X7 | (เสริม `[เลือก]`) char-level CNN/LSTM บน qname เทียบกับ RF หรือ Isolation Forest (เทรนจากทราฟฟิกปกติอย่างเดียว) | ภาพรวม |

## 11. การประเมินผล

**ระดับ dataset (X1, X2)**
- ตัวชี้วัด: precision, recall, F1, PR-AUC (เหมาะกับข้อมูลไม่สมดุลกว่า ROC-AUC), ROC-AUC, confusion matrix
- รายงานจำนวนตัวอย่างแต่ละคลาสในทุกชุด
- (ถ้าทำได้) ช่วงความเชื่อมั่นด้วย bootstrap

**ระดับเซสชันใน lab (X3–X5)**
- **หน่วยตัดสิน:** เซสชันโจมตีถือว่า "ตรวจพบ" ถ้ามีการแจ้งเตือน (MEDIUM ขึ้นไป) ที่ตรงกับ (agent_id, registered_domain) ในช่วงเวลาของเซสชัน; เซสชันปกติที่มีการแจ้งเตือนนับเป็นผลบวกลวง
- ตัวชี้วัด: precision, recall, F1, FPR (ระดับเซสชัน), เวลาจนแจ้งเตือนครั้งแรก, จำนวน event ก่อนแจ้งเตือน
- **ความถูกต้องของการระบุโปรเซส:** สัดส่วนการแจ้งเตือนที่โปรเซสตรงกับ ground truth (วัดผลส่วนแสดงผล ไม่ใช่การตัดสิน)
- ทุกตารางต้องแสดงจำนวนเซสชันเบื้องหลังแต่ละช่อง (จำนวนน้อยแปลว่าไม่น่าเชื่อถือ)

**ทั่วไป**
- ตรวจ evaluation script ด้วยมือกับ 5 กรณีที่รู้คำตอบก่อนใช้จริง และมี unit test จากตัวอย่างที่คำนวณเอง
- ตรึง random seed ของการแบ่งข้อมูล การเทรน และตัวสร้างทราฟฟิก; บันทึกเวอร์ชันของทุกคอมโพเนนต์และ hash ของไฟล์โมเดล
- **ไม่ปรับโมเดลหรือเกณฑ์ตามผลชุด test** (ทั้ง dataset และ lab)

**ภัยต่อความถูกต้องของผล:** dataset เดียวจาก testbed เดียว, domain shift ระหว่าง dataset กับ lab, ฉากสังเคราะห์ไม่เหมือนจริง, เครื่องมือโจมตีมีน้อย (ส่วนใหญ่เขียนเอง), ป้ายกำกับของ dataset อาจผิด, allowlist ที่เลือกมีผลต่อผลมาก, ข้อมูลฝั่ง endpoint ไม่มี qtype/ขนาดคำตอบ, ไม่ครอบคลุม DoH/DoT และการหลบเลี่ยงของผู้โจมตีจริง

## 12. บทบาทของสมาชิกสองคน

### 12.1 สรุปสั้นสำหรับคนนอก (ใส่ในเอกสารนำเสนอได้)
- **คนที่ 1 (ฝั่งเครื่องปลายทางและ lab):** สร้างโปรแกรม agent บน Windows ที่คอยจดว่า "โปรแกรมไหนถามชื่อเว็บอะไร" แล้วส่งให้ระบบกลาง ตั้ง lab และสร้างสถานการณ์ทดสอบ
- **คนที่ 2 (ฝั่งโมเดลและระบบกลาง):** เตรียม dataset เทรนโมเดล Random Forest สร้างระบบกลางที่ใช้โมเดลตัดสินว่าอันไหนน่าสงสัยพร้อมบอกว่ามาจากโปรแกรมไหน และวัดผล
- **ทำร่วมกัน:** กำหนดรูปแบบข้อมูลที่สองฝั่งคุยกัน, feature extractor (ต้องตรงกันทั้งสองฝั่ง), ออกแบบกรณีทดสอบ และเขียนเล่ม

### 12.2 ตารางงานละเอียด
| งาน | คนที่ 1 | คนที่ 2 |
|---|---|---|
| สัญญา JSON (ข้อ 6) | ร่วม | ร่วม (ตกลงสัปดาห์ 1–2) |
| Windows VM, Sysmon, agent (collector, spool, sender) | **รับผิดชอบ** | ช่วยทดสอบ |
| Kali VM: DNS server ใน lab, สคริปต์ตรวจ isolation | **รับผิดชอบ** | ช่วย |
| ตัวสร้างทราฟฟิก (`exfil_sim`, ฉากปกติ) และ ground truth | **รับผิดชอบ** | ตรวจรูปแบบ |
| ตรวจ dataset และ loader | ช่วยตรวจ | **รับผิดชอบ** |
| feature extractor (`features/`) | ร่วมออกแบบ, ตรวจกับข้อมูลจาก agent | **รับผิดชอบหลัก** |
| เทรน RF + baseline, เลือกเกณฑ์, model card | ตรวจด้วยมือ | **รับผิดชอบ** |
| Detection server (API, SQLite, ทำนาย, allowlist) | ช่วยทดสอบ | **รับผิดชอบ** |
| Replay harness และตัวประเมินผล | ตรวจด้วยมือ | **รับผิดชอบ** |
| วัดภาระ/ความน่าเชื่อถือของ agent (X6) | **รับผิดชอบ** | วัดเวลาทำนายฝั่ง server |
| หน้าแสดงผล/CLI แจ้งเตือน (แสดงโปรเซส) | ช่วย | **รับผิดชอบ** |
| เล่ม, สไลด์, เดโม | ร่วม | ร่วม |

> `[เลือก]` ปรับสลับตามความถนัด แต่ทุกคนต้องอธิบายส่วนของอีกฝ่ายได้ในระดับภาพรวมตอนสอบ โดยเฉพาะ**ทั้งสองคนต้องอธิบายได้ว่า Random Forest ทำงานอย่างไรและใช้ feature อะไร**

## 13. แผน 16 สัปดาห์ `[กำหนด: ปรับตามปฏิทินจริง]`

| สัปดาห์ | งาน | ผลลัพธ์ที่ต้องได้ |
|---|---|---|
| 1–2 | ศึกษา (DNS, client-server, Sysmon, Random Forest), ถามอาจารย์ตามข้อ 2, ทบทวนวรรณกรรม, เตรียม VM, ตกลงสัญญา JSON, **ดาวน์โหลดและเปิดดู dataset** | ข้อตกลงกับอาจารย์, VM พร้อม, สัญญา JSON v1, รายงานโครงสร้าง dataset |
| 3–4 | คนที่ 1: collector อ่าน Sysmon → JSONL, DNS server ใน lab; คนที่ 2: loader + feature extractor + แบ่งข้อมูลแบบกลุ่ม | event จริงถูกบันทึก; ตาราง feature จาก dataset |
| 5–6 | คนที่ 1: agent ส่งถึง server (batch, retry, spool), ตัวสร้างทราฟฟิก; คนที่ 2: เทรน baseline + RF v1, server รับ event | ท่อ agent → server ทำงาน; ผล RF v1 บน validation |
| 7–8 | ต่อ server กับโมเดล (ทำนาย + allowlist + แจ้งเตือนพร้อมโปรเซส), replay harness, ตรวจ feature จากข้อมูล agent จริงเทียบกับที่คาด | ท่อครบ end-to-end |
| 9–10 | ปรับโมเดลบน validation แล้ว**ตรึงโมเดลและเกณฑ์**, รัน X1–X2 บน test ของ dataset; **จุดตัดสินใจ สัปดาห์ 10** | ผล X1–X2, ไฟล์โมเดลที่ตรึงแล้ว |
| 11–12 | เก็บฉาก lab ชุด test, รัน X3–X6, หน้าแสดงผลแจ้งเตือนอย่างง่าย | ผลทดลองครบ |
| 13 | วิเคราะห์ข้อผิดพลาดทีละกรณี, (เสริม X7) | บทวิเคราะห์ฉบับร่าง |
| 14 | เดโมรันซ้ำได้, README, ตรึงเวอร์ชันทุกอย่าง | repo ที่ทำซ้ำได้ |
| 15 | เขียนเล่ม บท 4–5 และสไลด์ | เล่มฉบับร่างเต็ม |
| 16 | แก้ไข, ซ้อมนำเสนอ | ส่งเล่ม |

**จุดตัดสินใจสัปดาห์ 10:** ต้องมีท่อ agent → server → ทำนายด้วย RF → ประเมินผลครบ ถ้าไม่ทัน ตัดตามลำดับนี้ก่อน: X7 → หน้าแสดงผล (เหลือ CLI) → M2 (เหลือ M1) → B-GBM **ห้ามตัดการแบ่งข้อมูลแบบกลุ่ม, กรณีหลอก, การทดสอบย้ายโมเดลมา lab (X3) และการวัดความน่าเชื่อถือของ agent**

## 14. ทะเบียนความเสี่ยง

| ความเสี่ยง | ผลกระทบ | วิธีรับมือ |
|---|---|---|
| dataset ไม่มี qname ดิบ หรือมีแต่ feature ที่ฝั่ง agent คำนวณไม่ได้ | เทรนโมเดลที่ใช้กับ agent ไม่ได้ | เปิดดู dataset สัปดาห์ 1–2 ทันที; ถ้าจำเป็นสกัดจาก PCAP เอง หรือคุยกับอาจารย์เปลี่ยน dataset |
| ข้อมูลรั่วระหว่าง train/test (โดเมนเดียวกันอยู่ทั้งสองฝั่ง) | คะแนนสูงเกินจริง | แบ่งแบบกลุ่มตามโดเมน, ลบแถวซ้ำ, unit test ตรวจการรั่ว |
| feature ตอนเทรนกับตอนใช้คำนวณต่างกัน (train/serve skew) | โมเดลพังเงียบๆ ใน lab | ใช้ `features/` ชุดเดียว; test เปรียบเทียบ feature ของ qname เดียวกันจากทั้งสองทาง |
| โมเดลใช้ใน lab ได้แย่ (domain shift) | ผลใน lab ต่ำ | เป็นผลวิจัยที่รายงานได้ (H1); วิเคราะห์ว่า feature ไหนเพี้ยน; ไม่แอบเทรนด้วยข้อมูล lab test |
| ข้อมูลไม่สมดุลมาก | accuracy หลอกตา | ใช้ precision/recall/PR-AUC, `class_weight`, รายงานจำนวนแต่ละคลาส |
| Sysmon ติดตั้ง/อ่าน event ไม่ได้ตามที่คาด | agent ไม่มีข้อมูล | ทำ prototype สัปดาห์ 3; เตรียมทางสำรอง (DNS Client/ETW) |
| allowlist ทำให้ผลดูดีเกินจริง | ผลเชื่อถือไม่ได้ | รายงานผลแบบไม่มี allowlist ด้วยเสมอ (X5), ฉาก A3/B4 |
| เวอร์ชัน scikit-learn ไม่ตรงระหว่างเครื่อง | โหลดโมเดลไม่ได้/ผลต่าง | ตรึงเวอร์ชันใน requirements, บันทึกใน model card |
| antivirus ใน Windows VM ขวางตัวสร้างทราฟฟิก | ทดสอบไม่ได้ | ปรึกษาอาจารย์ ห้ามแก้ด้วยการเพิ่มการหลบเลี่ยง |
| งานเกินเวลา | ส่งไม่ครบ | จุดตัดสินใจสัปดาห์ 10 และลำดับการตัด |
| ตัวเลข evaluation ผิดโดยไม่รู้ตัว | ผลทั้งเล่มผิด | ตรวจด้วยมือ, unit test, checklist ข้อ 23 |

## 15. จริยธรรมและกฎหมาย

- agent เก็บชื่อโปรเซสและโดเมนที่ถูกถาม ซึ่งสะท้อนพฤติกรรมผู้ใช้ **ทดสอบเฉพาะบน VM ของทีมเอง** ไม่ติดตั้งบนเครื่องของผู้อื่น
- เก็บข้อมูลน้อยที่สุด (ข้อ 6), pseudonym ชื่อผู้ใช้ และไม่ส่งผลลัพธ์คำตอบ DNS
- ทราฟฟิกพื้นหลังจริงที่เก็บจาก VM เป็นข้อมูลส่วนบุคคลของผู้ใช้ VM: ปกปิดหรือไม่เผยแพร่ ไม่ commit ข้อมูลดิบเข้า git
- ตัวสร้างทราฟฟิกโจมตีส่งข้อมูลจำลองไปยังเซิร์ฟเวอร์ใน lab เท่านั้น ไม่ทำเครื่องมือสำหรับหลบเลี่ยงการตรวจจับและไม่มีการตอบโต้อัตโนมัติ
- **ตรวจเงื่อนไขการใช้ dataset** (การอ้างอิง, การแจกจ่ายต่อ) และไม่ commit dataset เข้า git
- อ้างอิง พ.ร.บ.คอมพิวเตอร์ฯ และ PDPA `[ตรวจสอบตัวบทฉบับปัจจุบันก่อนอ้างอิงในเล่ม]`
- ตรวจเงื่อนไขการใช้รายชื่อโดเมนและซอฟต์แวร์ทุกตัว (Sysmon, ไลบรารี)

## 16. สิ่งที่ส่งมอบ

1. Agent (Python) พร้อมคู่มือติดตั้งบน Windows
2. ไปป์ไลน์เทรน (loader, feature extractor, train/evaluate) ที่รันซ้ำได้ + **ไฟล์โมเดล Random Forest ที่ตรึงแล้ว + model card** (ข้อมูลที่ใช้เทรน, feature, ไฮเปอร์พารามิเตอร์, เกณฑ์, ผลบน validation/test, ข้อจำกัด, เวอร์ชันไลบรารี, hash)
3. Detection server พร้อมไฟล์ config (เกณฑ์, allowlist, path โมเดล)
4. ชุดฉากทดสอบ + ตัวสร้างทราฟฟิกที่ทำซ้ำได้ + ground truth (ไม่แจกข้อมูลจริงดิบ)
5. Replay/evaluation harness และผลทดลอง X1–X6 (และ X7 ถ้าทำ) พร้อม manifest
6. เล่มโครงงาน สไลด์ และเดโมที่รันซ้ำได้

## 17. แหล่งอ้างอิงที่ต้องตรวจก่อนอ้างอิง `[ตรวจสอบ]`

- เอกสาร Sysmon ของ Microsoft Sysinternals (Event ID 22 DNSEvent และฟิลด์) บน learn.microsoft.com
- GraphTunnel: "GraphTunnel: Robust DNS Tunnel Detection Based on DNS Recursive Resolution Graph" (IEEE, document 10636232) และ github.com/ggyggy666/DNS-Tunnel-Datasets (README ขอให้อ้างอิงทั้ง dataset และบทความ)
- CIC-Bell-DNS-EXF-2021: unb.ca/cic/datasets/dns-exf-2021.html และบทความที่เผยแพร่ชุดข้อมูลนี้ (ใช้ถ้าทำ X9)
- บทความ IEEE Access 2024 ที่ใช้ชุด CIC-Bell-DNS-EXF-2021 กับ SIEM
- Breiman, "Random Forests", Machine Learning, 2001
- เอกสาร scikit-learn: `RandomForestClassifier`, `GroupKFold`/`StratifiedGroupKFold`, model persistence
- Lundberg & Lee, "A Unified Approach to Interpreting Model Predictions" (SHAP), NeurIPS 2017 (ถ้าใช้ SHAP)
- Sabir et al., "Machine Learning for Detecting Data Exfiltration: A Review" (arXiv 2012.09344) และงานสำรวจ DNS tunneling อื่นๆ (Nuojua et al. 2017; SANS white paper)
- งานที่ใช้ ML ตรวจ DNS exfiltration/tunneling ด้วย lexical feature (ค้นเพิ่มเพื่อใช้เทียบ feature และผล)
- เอกสาร Event Log/ETW ของ Windows สำหรับทางสำรอง
- รายชื่อโดเมนยอดนิยมสำหรับงานวิจัย (เช่น Tranco) และ public suffix list

## 18. สิ่งที่ต้องทำต่อ

1. ถามอาจารย์ตามข้อ 2 (dataset, ใช้ข้อมูล lab เทรนได้ไหม, allowlist, baseline, หน้าจอ, เกณฑ์ให้คะแนน)
2. ดาวน์โหลด dataset และเปิดดูโครงสร้างจริง (prompt ขั้น 5) **ก่อน**ออกแบบ feature
3. อ่าน `client_server_primer_for_agent_project.md` และทำแบบฝึกหัด
4. เตรียม Windows VM และ Kali VM ตาม `lab_setup_guide_vmware_kali_windows.md` แล้วทำ prototype อ่าน Sysmon Event ID 22 ให้ได้ภายในสัปดาห์ 3
5. กรอกข้อ 21 (การตัดสินใจ) แล้วเริ่มใช้ prompt ส่วน B ทีละขั้น

---

# ส่วน B: ชุด Prompt สำหรับให้ AI สร้างเครื่องมือ

## 19. วิธีใช้ส่วนนี้ (อ่านก่อน)

1. **ทำทีละขั้น** (ข้อ 22 ขั้นที่ 0 → 13) ทุกขั้นจบด้วยรายการ "ต้องตรวจเอง" ตรวจก่อนไปขั้นต่อไป
2. **คนที่ 1 ใช้ขั้น 2, 3, 3b, 9** (lab, agent, ตัวสร้างทราฟฟิก) **คนที่ 2 ใช้ขั้น 4, 5, 6, 7, 8, 10, 11, 12** (server, dataset, feature, เทรน, detection, ประเมิน) ขั้น 0, 1, 13 ทำร่วมกัน และขั้น 6 (feature) ต้องให้คนที่ 1 ตรวจด้วย
3. **วาง Master Prompt (ข้อ 20) เป็นไฟล์บริบทถาวร** ของ repo (เช่น `CLAUDE.md`) แล้วเติมข้อ 21
4. **prompt เขียนเป็นภาษาอังกฤษ** เพื่อให้ AI ตีความข้อกำหนดทางเทคนิคแม่นขึ้น คุณสั่งและคุยกับ AI เป็นภาษาไทยได้ตามปกติ
5. ขั้นที่ต้องอ่านข้อมูลจริง (ขั้น 3 อ่าน Sysmon, ขั้น 5 อ่าน dataset) **ให้ AI ดูตัวอย่างจริงก่อนเขียนโค้ด** ห้ามให้เดาโครงสร้างจากความจำ
6. **ตรวจนโยบายการใช้ AI ของมหาวิทยาลัย/อาจารย์** ทั้งสองคนต้องอธิบายโค้ดแกนหลักของตัวเองได้ และรู้ภาพรวมของอีกฝั่ง
7. **ห้ามเชื่อตัวเลขที่ AI รายงานโดยไม่ตรวจ** โดยเฉพาะผลเทรนและตัวประเมินผล (ข้อ 23)

## 20. Master Prompt (บริบทถาวร)

คัดลอกบล็อกด้านล่างทั้งหมด:

```text
# PROJECT CONTEXT (read fully before doing anything)

You are helping two university students build a research prototype for a graduation project:
"An Endpoint Agent for Detecting DNS-Based Data Exfiltration Using a Random Forest Model Trained on a Public Dataset and Evaluated with a Trap-Based Benchmark".

## What this project is
- A Windows endpoint AGENT (Python) that captures DNS query events together with the originating process (via Sysmon Event ID 22 or a verified fallback), normalizes them to a versioned JSON schema, spools them locally, and sends them in batches to a central SERVER.
- An OFFLINE ML PIPELINE that loads a public labeled DNS tunnel dataset (GraphTunnel / DNS-Tunnel-Datasets, PCAP files under data/raw/DNS-Tunnel-Datasets-main/, structure to be inspected first), extracts features with a SHARED feature module, splits data by group (registered domain) to avoid leakage, trains a RANDOM FOREST classifier (scikit-learn) plus baselines, and saves a versioned model file with a model card.
- A SERVER (Python, FastAPI + SQLite) that ingests events, computes features with the SAME shared feature module, predicts with the frozen Random Forest, applies an offline domain allowlist as a post-filter, stores alerts with explanations AND the originating process info, and exposes a simple view (API + HTML table or CLI).
- An offline REPLAY/EVALUATION harness that feeds recorded lab events and ground-truth sessions through the SAME detection code and computes metrics.
- "Agent" here means an endpoint/monitoring agent, NOT an AI agent.
- Machine learning: classical ML only. Random Forest is the main model. Baselines: an entropy+length rule, Logistic Regression, and one gradient-boosting model (XGBoost or LightGBM, per DECISIONS). NO LLMs anywhere. No deep learning unless the user explicitly starts the optional step.
- PROCESS INFORMATION IS FOR DISPLAY ONLY. It is shown in alerts to say where a query came from. It is NEVER used as a model feature or in the verdict (the public dataset has no process data).
- The scientific value is the EVALUATION: leakage-free grouped splits, comparison with baselines, feature-group ablation, transfer of the frozen model from the public dataset to endpoint data in the lab (domain shift), benign "trap" scenarios, allowlist on/off, honest reporting of limitations, and agent overhead/reliability.

## Hard safety and scope rules
1. All traffic runs ONLY inside an isolated lab: Host-only VMware network, no internet route. Use only reserved ".test" names for anything attacker-controlled. Never send DNS queries to real domains, real resolvers, or third-party hosts. Simulators must refuse targets/resolvers outside the lab (configurable allowed subnet + .test suffix).
2. The attack simulator sends ONLY dummy/random test data to the lab's own authoritative server. It never reads user files, secrets, clipboard, keystrokes, screens, or system data.
3. NO evasion features: do not add obfuscation, process hiding, antivirus/EDR evasion, persistence tricks, anti-analysis, or adversarial examples crafted to fool the model. If antivirus blocks something, stop and tell the user.
4. NO active response: the system detects and reports only. Never kill processes, block domains, or modify the endpoint.
5. Data minimization: the agent collects only timestamp, process id/guid/name/path, query name, query status (and query type if the source provides it). It does NOT forward query results by default. Usernames, if used, are pseudonymized. Raw captured data and the public dataset are never committed to git.
6. If a request would violate these rules, stop and tell the user.

## Working rules
- Work on ONE step at a time (the user will tell you which). Do not implement later steps early.
- Do NOT guess. If a requirement, file format, event field, dataset column, library behavior, or design choice is unspecified, ASK a short question or list your assumption clearly and wait. Never invent the structure of Sysmon events, Windows APIs, or the dataset: inspect real samples the user provides.
- Prefer simple, readable code. Students must be able to explain every line.
- Python 3.11+. Type hints, docstrings, pathlib, no global mutable state.
- Dependencies (pin exact versions in requirements files): fastapi, uvicorn, pydantic, requests (or httpx), pyyaml, pytest, psutil, pandas, pyarrow, numpy, scikit-learn, joblib, matplotlib; the chosen gradient-boosting library (xgboost or lightgbm) for the baseline only; a Windows event-log reader for the agent only (propose one, e.g. pywin32 or the wevtutil command; justify). Ask before adding anything else (e.g. shap).
- Separate requirements for agent (Windows) and server/ML/eval (Linux). scikit-learn version must be identical wherever a model is trained or loaded.
- FEATURES: one shared module (features/) used by training, the server, and replay. Only features computable from BOTH the dataset and agent events with the same meaning. Forbidden as model inputs: qtype, response size, TTL, packet sizes, IPs, any process field.
- DETECTION code (features + model predict + allowlist + verdict) is a pure library: no network, no file I/O during prediction (the model is loaded once at startup), deterministic.
- Every random operation takes an explicit seed (data split, model random_state, simulators). Every training run and experiment writes a manifest (git commit if available, package versions, config copy, seeds, SHA-256 of input files and of the model file).
- Every module has pytest tests. Tests for features and metrics use tiny hand-computed examples (write the expected numbers in comments).
- Data discipline: dataset split into train/validation/test BY GROUP (registered domain, or capture/session if available), deduplicated before splitting; hyperparameters and decision thresholds are chosen on validation only; the dataset test split is used once at the end. Lab scenarios are NEVER used for training; lab split="dev" is for checking the system works, split="test" is evaluated only after the model and thresholds are FROZEN.
- Never report or claim results you have not computed by running the code. Do not fabricate numbers, citations, dataset columns, event fields, or tool behavior. If you cannot run something, say so.
- After each step: summarize what you built, how to run it, what the tests cover, assumptions made, and what the students should manually verify. Then STOP and wait.

## Key definitions (do not change without asking)
- Feature groups: F1 lexical per query (qname/subdomain length, label count, max label length, Shannon entropy of the subdomain, digit ratio, vowel/consonant ratios, unique-char count, longest consonant run, hex/base32/base64 charset flags); F2 behavior in a time window per (source host or agent_id, registered_domain): unique-subdomain count, query count, summed subdomain length, inter-arrival mean/std, repeated-name ratio. F2 only if the dataset supports it (verify).
- Classification unit: M1 per query (F1) is the main deliverable; M2 per window (F2 + window statistics of F1) is an experiment if the dataset allows.
- Verdicts from the model probability p and the allowlist: HIGH = p >= t_high and domain not allowlisted; MEDIUM = t_med <= p < t_high and not allowlisted; INFO = p >= t_med but allowlisted (log only); otherwise none. Thresholds and allowlist live in YAML config, chosen on validation, then frozen. Every alert carries p, model version/hash, top-5 feature values by importance, the allowlist decision, and the process info (pid, guid, name, image_path).
- Detection window default 60 s, configurable.
- Event JSON schema is versioned (schema_version) and shared in common/schema.py. Events have a unique event_id; the server de-duplicates.
- Ground truth (lab): sessions.yaml with session_id, kind (attack|benign), scenario, tool, split (dev|test), agent_id, process {pid, image_path}, registered_domain, start_utc, end_utc, params, rate_class, seed.
- Lab session-level scoring: an attack session is detected if an alert (MEDIUM or above) matches (agent_id, registered_domain) within its time range; a benign session with a matching alert is a false positive. Separately report whether the alert's process matches the ground-truth process (display correctness).
- Attack scenarios: A1 script from user folder; A2 different encodings/chunk sizes; A3 exfil to a zone placed in the allowlist (expected to be missed when the allowlist is on); A4 rate sweep (fast/medium/slow/low_and_slow).
- Benign scenarios: B1 browser; B2 antivirus/updater; B3 developer tools; B4 auto-generated subdomains on a non-allowlisted domain (expected false positives); B5 TXT/SPF/DKIM lookups; B6 Windows background traffic; B7 legitimate heartbeat.
- Experiments: X1 RF vs baselines on dataset test; X2 feature-group ablation; X3 frozen model on lab test scenarios; X4 rate sweep; X5 allowlist on/off; X6 agent reliability/overhead and server prediction latency; X7 optional char-CNN/LSTM or Isolation Forest.

## Repository layout (propose changes before deviating)
- common/ (schema.py, domain.py for registered-domain extraction, utils)
- agent/ (collector, normalize, spool, sender, config, main)
- features/ (lexical.py, window.py, build.py — shared by ml/, detection/, eval/)
- ml/ (dataset loaders, split.py, train.py, baselines.py, evaluate.py, model_card.py)
- detection/ (model loading, predict, allowlist, verdict, explanation)
- server/ (api, storage, alerts_view)
- sim/ (exfil_sim.py, benign scenarios, session writer)
- lab/ (Kali: dns servers, isolation check scripts, docs)
- eval/ (replay.py, metrics.py, run_experiment.py, report.py)
- configs/ (detection thresholds, allowlist, training configs, experiment configs)
- models/ (model files + model cards + hashes; small, committed only if allowed by DECISIONS)
- data/ (gitignored: dataset, lab captures)  results/ (gitignored except small summaries)
- tests/  docs/decisions.md (log of every design decision and assumption)

## Communication
- The users write Thai or English; reply in their language, but keep code, identifiers, comments and docs in English.
- Be concise. Ask at most a few focused questions at a time.
```

## 21. การตัดสินใจที่ตกลงแล้ว (กรอกก่อนเริ่ม แล้ววางต่อท้าย Master Prompt)

```text
# DECISIONS MADE BY THE STUDENTS (fill in; if blank, ask us)
- Main model: Random Forest (scikit-learn)  [decided]
- Gradient-boosting baseline: lightgbm  [decided 2026-12-14]
- Training dataset and local path: GraphTunnel / DNS-Tunnel-Datasets at data/raw/DNS-Tunnel-Datasets-main/  [decided 2026-12-07, replaces CIC-Bell-DNS-EXF-2021]
- Raw qnames available in the dataset: no: extract from PCAP with a stdlib struct parser in ml/ (no new dependency)  [decided 2026-12-07, DM-1]
- Classification unit: M1 per query only (M2 would mostly encode the collection setup; at most a caveated experiment or on lab data)  [decided 2026-12-07, DM-1]
- Grouping key for splits: positives by tool family (dnscat2, dnspot, iodine, DNS-shell, tuns; leave-one-family-out CV); negatives by registered domain. All tunnel traffic uses one domain (ggy666.tk)  [decided 2026-12-07, DM-1]
- Dataset folder roles: train/val = tunnel/ minus tunnel/dns2tcp-key/ (duplicate of unkownTunnel/dns2tcp-key.pcap) + normal/; test (once) = normal test groups + unkownTunnel/; robustness only after freezing = crossEndPoint/, wildcard/. Queries (QR=0) only; drop in-tunnel queries not under ggy666.tk; drop empty-sub rows; accept the small benign set (~71k, mostly www.) and check the www artifact in DM-4  [decided 2026-12-07, DM-1]
- Dataset license: no redistribution of raw data; cite the dataset and the GraphTunnel paper (IEEE 10636232)  [decided 2026-12-07]
- Split ratios: 70/15/15 by registered-domain group for normal  [decided 2026-12-07, DM-1]
- www artifact rule: drop benign rows whose sub is exactly 'www'; strip the trailing '.www' label from tunnel subs before computing features (all GraphTunnel tunnel subs end in '.www', a capture-setup artifact the model learned as a shortcut, DM-4). Applies to training/validation/test/robustness the same way; inference is unchanged  [decided 2026-12-20]
- Positive label = data-carrying tunnel queries only: after the www rule, drop positive rows whose sub is 10 characters or shorter (tunnel control/polling such as tuns r1/r2/creset and iodine short polls; they carry no exfiltrated data and look like short benign names). Applied identically to every positive set (train/val/test_unknown/robustness). Benign rows are not filtered. Inference is unchanged; short control queries are a documented per-query limit, left to window (M2) behaviour  [decided 2026-12-21]
- Model-selection metric: recall at FPR <= 1% on leave-one-family-out grouped CV on train (PR-AUC reported as secondary)  [decided 2026-12-21]
- Threshold selection rule: t_med = lowest threshold with FPR <= 1% on validation  [decided 2026-12-14]; t_high = lowest threshold whose precision >= 0.95 at an assumed attack prevalence of 1:100, computed from the pooled out-of-fold grouped-CV scores on train (precision = TPR*pi / (TPR*pi + FPR*(1-pi)), pi = 1/101)  [revised 2026-12-21: the old validation precision rule gave t_high < t_med because validation is 72% positive]
- Model for DM-5: Random Forest models/rf_fs1.0_20261221_dc (RF and B-GBM tie on grouped CV; RF is the planned main model and easier to explain)  [decided 2026-12-21]
- Accepted known limitations before DM-5: (1) a held-out DNS-shell family is not detected at FPR 1% (recall 0; its pattern differs from the other training families); (2) lab-benign FPR at t_med on validation is 1.84% (GraphTunnel benign 0.11%). No extra dataset for now; revisit after DM-5 test_unknown results  [decided 2026-12-21]
- After DM-5 (tcp-over-dns recall 0.209, ozymandns 0.019 at t_med; wildcard benign FPR 50.4%): add more varied positives from our own lab generator (sim/exfil_sim.py, dummy seeded data, .test zones only), not from another public dataset. test_unknown is now spent: after any retrain its numbers are no longer an unbiased estimate and must be reported as such; a new untouched evaluation set is required  [decided 2026-12-21]
- Retrain with synthetic positives (DM-4c): positives = GraphTunnel train families (www rule + data-carrying filter) + sim/exfil_sim.py offline names. Synthetic groups = profile_id; selection by leave-one-group-out recall at FPR<=1% over tool families AND profiles. Held out, never used for training/selection/thresholds: profiles P03_s16_seqdash, P09_s20_pfx_d, P12_s30_3lab, P14_s10_counter, regenerated with a fresh seed (98765). They are evaluated ONCE later together with a NEW benign set (a fresh lab collection, incl. non-browser apps), because the DM-5 benign test split is spent. Synthetic rows are capped/weighted so they do not swamp the GraphTunnel families  [decided 2026-12-21]
- After DM-4c (model rf_fs1.0_20261221_syn NOT adopted: iodine LOGO recall 0, generator-layout artifact, t_high unreachable; frozen dc model stays the main model): retrain DM-4d with the generator meta labels (seq/session/counter) stripped from synthetic training names, synthetic rows weighted lower, and RF vs LR vs GBM compared on the same LOGO metric. Held-out profiles, spent sets and the no-freeze rule unchanged [decided 2026-12-21].
- After DM-4d: stop training with synthetic data for now; no DM-4c/DM-4d model is adopted (iodine recall about 0 in all of them, cause unknown). The frozen models/rf_fs1.0_20261221_dc stays the main model, thresholds unchanged. Its limitations (DNS-shell-like unseen tools, short/medium-label tools, wildcard benign) are accepted and recorded in docs/known_limitations.md for the thesis. Held-out profiles P03/P09/P12/P14 (seed 98765) stay unused  [decided 2026-12-22]
- Generator sending (G-1, G-3): rates 2, 0.2, 0.02 and 0.002 queries/s confirmed [decided 2026-12-23]; sim/lab_send.py, sim/session_writer.py and lab/check_sim.py built the same day, first session on the VMs passed; base64url is not used in the lab
- M2 window detection (docs/M2_design.md): a fixed rule on volume V and flagged-name count F over 600 s and 3600 s windows, no trained window model; M1 unchanged. MEDIUM only until the lab evaluation; false-alert budget 1 per 8 h on benign-dev; A4 rate classes 2 / 0.2 / 0.02 / 0.002 queries/s. v_min and f_min are set by the calibration rule in that file. Refines the DM-1 unit decision above  [decided 2026-12-22]
- Use lab data for training: yes, BENIGN ONLY  [decided 2026-12-07]. Reason: GraphTunnel normal/ is ~93% bare domains and its subs are mostly 'www'; two public CIC-Bell sources were checked and rejected (one CSV all labelled 'spam' with ~4.5k usable subs; the EXF-2021 PCAPs have snaplen 96, so long names are truncated). Collection: the Windows lab VM with Sysmon Event ID 22 (DnsQuery exclude list empty = log everything), in NAT mode with NO attack or simulator running, normal use (browser, video, Office/Teams, Windows Update, dev tools), each session's start/end recorded; dedicated VM and accounts only, no personal accounts. Export Event ID 22 as XML to data/raw/lab_benign/ (gitignored, never committed). Leakage rules: lab benign collection sessions are separate from the lab evaluation scenarios B1-B7 (different days, recorded in sessions.yaml as split=train); groups by registered domain shared with the GraphTunnel benign groups; report metrics per source and run a source-classifier check in DM-4.
- Where training runs: [host machine | Kali VM]; scikit-learn version: [x.y.z]
- Explanation per alert: [top-5 feature values | + SHAP (adds dependency)]
- Event source on Windows: [Sysmon Event ID 22 | Windows DNS-Client event log/ETW fallback | undecided: verify first]
- Event-log reading method in the agent: wevtutil subprocess with bookmarks, no new dependency  [decided 2026-12-23]. AG-2 (agent/, collect only) done the same day: lab.check_agent PASS on the Windows VM, 20 of 20 names, and a lookup made while the agent was stopped was collected after its restart. AG-3 the same day, chain checked on the VM: hash chain, `--verify`, size limit; a spool full of unsent events pauses reading instead of dropping them. AG-4 the same day, checked on both VMs with a server outage (AG-5, heartbeat, the same day, checked on both VMs): http.client, no new dependency; a refused batch is never dropped, it is tried again every 60 s at most
- Server framework: FastAPI  [decided 2026-12-22]
- Storage: SQLite, as already specified in docs/04_server.md (used by the P0 skeleton)
- P0 done offline 2026-12-22: contract/schemas, fixtures, common/schema.py, and a walking skeleton (server/, detection/, tests/e2e/) with a toy model. CR-003 and CR-004 approved. The skeleton is not ready for the lab: see the list at the top of server/app.py
- V-1 done 2026-12-22: `python -m server --config configs/server.yaml` (template: configs/server.example.yaml; the real file and secrets/ are ignored by git). Rate limit is per agent, 5 requests/s with a burst of 20 (starting values, not measured)
- V-2 and V-3 done 2026-12-22: full SQLite schema with an append-only audit_log, POST /v1/heartbeat, silent agents, sequence gaps, clock difference, GET /api/v1/agents. CR-005 approved. An agent that stays silent is written to the log and audit_log and shown in the agents list; it is not an alert, because the contract has no such alert kind
- V-4 to V-6 done 2026-12-22: model and manifest hashes checked before loading, M2 connected (MEDIUM only, not calibrated), background scoring with timeout and late scoring, dashboard login and API. CR-006 approved. If the model is refused, the server still starts and saves events, and scores them after the files are fixed. Accounts are created with python -m server.accounts; there is no default account. V-7 done the same day: batches, refusals and changed settings are in the audit log. O-4 done the same day: scripts/agents.py creates, replaces and revokes agent tokens and keys. The server role's stages are complete; the server serves dashboard/static/ since UI-1 (2026-12-22: mock API and first page done; UI-2 the same day: filters, paging, alert detail and triage; UI-3 the same day: overview with chart, agents and model pages; UI-4 the same day: expired sessions, unsaved notes, empty and error states; UI-5 the same day: automatic browser tests in tests/e2e/test_dashboard_browser.py).
- DNS servers on Kali: lab/dns_server.py, written with the standard library only (no new dependency), UDP, other names NXDOMAIN by default. O-2 and O-3 done 2026-12-22, checked on the Kali and Windows VMs (lab addresses 192.168.150.10 and .20)
- Allowlist source: [static file | popularity list downloaded in advance (name it) | both] ; shared-hosting handling: [yes/no/describe]
- Window sizes to evaluate: [30, 60, 300]
- Agent edge-filtering: [none: send everything | drop allowlisted names (document the risk)]
- Server dashboard: [API only | CLI | simple HTML table]
- Windows version / VM resources: [fill in]
- Commit model files to git: [yes (small) | no]
- Number of lab sessions per scenario/rate: [e.g. 5]
- Team split: person 1 = agent + lab DNS + simulators + overhead tests; person 2 = dataset + features + training + server + evaluation
```

## 22. Prompt ทีละขั้น

### ขั้น 0: โครงโปรเจกต์ (ทำร่วมกัน)
```text
STEP 0 — Scaffold the repository.

Create the layout from the context (common/, agent/, features/, ml/, detection/, server/, sim/, lab/, eval/, configs/, models/, tests/, docs/, data/, results/). Add pyproject.toml so packages install with "pip install -e .", SEPARATE requirements files (requirements-agent.txt for Windows; requirements-server.txt for Linux server/ML/eval), pinned exact versions, .gitignore (data/, results/, *.jsonl, *.parquet, *.pcap, *.evtx, *.csv under data/, __pycache__, .venv; models/ per DECISIONS), README.md (goal, safety rules, how to run placeholder), docs/decisions.md (first entry = decisions from DECISIONS), and a trivial pytest. Add stub CLIs: agent main, server main, train, replay, report (each prints "not implemented").
Do NOT implement logic. Do not install extra dependencies. Finish with: how to set up each venv, install, run tests; and any decision you need from us.
```
**ตรวจเอง:** สร้าง venv ทั้งสองฝั่งได้, `pytest` ผ่านทั้ง Windows และ Linux

### ขั้น 1: สัญญาข้อมูล (ทำร่วมกัน)
```text
STEP 1 — Event schema and contract.

Goal: a versioned JSON contract between agent and server, shared in common/schema.py.

Implement with pydantic: Event {schema_version, event_id (uuid4 string), agent_id, ts_utc (ISO-8601 UTC, 'Z'), source, process {pid, guid (optional), image_path, name}, dns {qname, qtype (nullable), status (nullable)}} and Batch {schema_version, agent_id, events[]}.
Rules: reject unknown schema_version with a clear error; qname lowercased and trailing dot stripped; ts must be UTC; process.name derived from image_path if missing; field length limits (document them); never include DNS answers or usernames.
Also write a JSON-schema export and a docs/schema.md describing every field and its source in Sysmon (mark anything unverified as UNVERIFIED), and state clearly that process fields are for display only and are never model inputs.
Provide 6 hand-written fixture events (normal, long encoded-looking name, missing qtype, bad timestamp, oversized field, unknown schema version) and tests asserting accept/reject behavior.
```
**ตรวจเอง:** อ่าน `docs/schema.md` ทั้งสองคนและตกลงว่าตรงกัน ฟิลด์ที่ตรวจไม่ได้ถูกทำเครื่องหมาย UNVERIFIED

### ขั้น 2: Lab ฝั่ง Kali (คนที่ 1)
```text
STEP 2 — Lab DNS servers on the Kali VM.

Goal: DNS services for the isolated lab, plus an isolation check.
- Implement the authoritative + resolver behavior following DECISIONS. Requirements: answers only lab zones (exfil-lab.test and others configured in YAML, e.g. cdn-like.test, trusted-zone.test); for any other name behave per config (catch-all returning a fixed lab IP, or NXDOMAIN) and NEVER forward to external resolvers; bind only to the host-only interface IP given in config (never 0.0.0.0).
- Log every received query (UTC timestamp, source IP, qname, qtype, rcode) to JSONL. This log is used ONLY as a lab reference to measure agent event loss, not as detection input.
- lab/check_isolation.sh (or Python): from Kali, prove no route to the internet and that real names are not resolved outside the lab; print PASS/FAIL clearly.
- Document in lab/README.md how to point the Windows VM DNS to the Kali IP and how to switch VMware networks between NAT (setup) and Host-only (experiments).
Do not build the detection server in this step. Manual smoke test: from the Windows VM, nslookup a name under exfil-lab.test, see it in the JSONL log.
```
**ตรวจเอง:** รันสคริปต์ isolation จริงและดูว่า FAIL เมื่อเปิด NAT, PASS เมื่อ Host-only

### ขั้น 3: Agent บน Windows (คนที่ 1)
```text
STEP 3 — Windows agent: collector.

FIRST: I will paste 3–5 REAL Sysmon Event ID 22 events (XML) exported from our VM. Read them and tell me exactly which fields exist (e.g. UtcTime, ProcessGuid, ProcessId, QueryName, QueryStatus, Image). Do NOT assume fields that are not in the samples. Then confirm your field mapping to the common schema and wait for my OK.

Then implement the collector:
- Read new Sysmon DNS events in near real time following DECISIONS (event-log subscription/poll). Keep a bookmark so restarts do not lose or duplicate events.
- Normalize to the common Event schema; set source="sysmon_eid22"; qtype=None if the event lacks it. Capture process info at event time (do not look it up later by PID).
- Write every normalized event to a local spool file (JSONL, rotated by size) BEFORE any network send.
- Provide a "collect-only" mode that only writes JSONL (no server needed) for early testing.
- Config in YAML (agent_id, log channel, spool dir, batch size, server URL, token). Graceful shutdown (flush spool).
- Use only the allowed data fields; do not forward QueryResults; do not read files or user data.
Tests: parsing of the real sample XML fixtures (save them under tests/fixtures after anonymizing), schema validation, bookmark behavior (simulate restart).
```
**ตรวจเอง:** รัน `nslookup` หลายชื่อบน VM แล้วเปรียบเทียบจำนวนและเนื้อหาใน JSONL กับสิ่งที่พิมพ์จริง ดูโปรเซสที่ถูกระบุถูกต้อง

### ขั้น 3b: Agent: sender และความทนทาน (คนที่ 1)
```text
STEP 3b — Agent sender with batching, retry, and spool replay.

- Send batches (size/time thresholds in config) as JSON to POST /v1/events with a bearer token header. Include schema_version.
- Retry with exponential backoff and jitter on network errors/5xx; never drop events: unsent events stay in the spool and are retried in order after reconnect. A server response may report accepted/duplicate event_ids; use event_id to make retries idempotent. On 4xx, record the batch as rejected for inspection; do not retry forever.
- Do not block the collector while the server is down.
- Basic internal counters (events collected/sent/retried/failed) written to a status JSON every N seconds. These feed the agent reliability and overhead experiment (X6).
Tests: a fake HTTP server fixture; simulate server down then up; assert no event is lost and none is applied twice.
```
**ตรวจเอง:** ปิด server กลางทาง ส่งต่อ แล้วเปิดใหม่ ดูว่า event ไม่หายและไม่ซ้ำ

### ขั้น 4: Server ฝั่งรับข้อมูล (คนที่ 2)
```text
STEP 4 — Detection server: ingestion only.

FastAPI + SQLite following DECISIONS.
- POST /v1/events (bearer token): validate with common/schema.py, store events in SQLite (events table; unique event_id; index by agent_id, ts_utc, registered_domain), return {accepted:[ids], duplicates:[ids], rejected:[{id, reason}]}. Idempotent: duplicates are not an error.
- GET /v1/events (filters, pagination), GET /v1/health.
- Derive registered_domain at ingestion with common/domain.py (ask me which rule: simple rule for .test + a public-suffix approach for real names, offline snapshot only; no network lookups at runtime). The same function will be used by features/ and ml/.
- Server config in YAML. Structured logging. No model or detection yet.
Tests: schema rejection, duplicate handling, pagination, auth failure, registered-domain extraction on hand-written examples.
```
**ตรวจเอง:** ส่ง batch เดียวกันสองครั้ง ต้องไม่เกิดแถวซ้ำ; ส่งข้อมูลผิดรูปต้องถูกปฏิเสธพร้อมเหตุผล

### ขั้น 5: ตรวจ dataset และ loader (คนที่ 2) — ห้ามข้าม
```text
STEP 5 — Inspect the public dataset, then write a loader.

The dataset is at the path in DECISIONS.
FIRST, inspect the actual files and REPORT (do not write the loader yet): file list, formats, sizes, columns/fields, label columns and their values, class counts, a few example rows (redact nothing needed, it is public data), whether raw query names exist, whether per-query timestamps and a source-host identifier exist (needed for F2 window features), and whether any columns are derived from information our agent cannot see (qtype, response size, TTL, packet sizes). Check the license/terms file if present. Then propose:
  (a) which rows/labels map to "exfil" vs "benign" (and any categories to exclude, explaining why),
  (b) whether M2 (window features) is feasible,
  (c) the grouping key for splitting.
Wait for my approval.

After approval: implement ml/datasets.py returning a tidy DataFrame with at least {qname (normalized exactly like common/schema.py), registered_domain (via common/domain.py), label (0/1), source_host (if available), ts_utc (if available), origin_file}. Deduplicate and report how many rows were removed. Save to data/ as Parquet with a manifest (input file SHA-256, row counts per class).
Tests: normalization matches the server's normalization on the same strings; label mapping on a tiny fixture.
```
**ตรวจเอง:** เปิดดูไฟล์ dataset จริงด้วยตัวเองว่าตรงกับที่ AI รายงาน; จำนวนแต่ละคลาสสมเหตุสมผล; ตกลงกับอาจารย์ถ้าพบว่า dataset ไม่มี qname ดิบ

### ขั้น 6: Feature extractor ที่ใช้ร่วมกัน (คนที่ 2, คนที่ 1 ตรวจ)
```text
STEP 6 — Shared feature module (features/).

Implement features/ as pure, deterministic functions used by ml/, detection/ and eval/.
- lexical.py: F1 features from a normalized qname and its registered_domain, exactly as listed in the context. Define precisely: how the subdomain is obtained (qname minus registered_domain), how multi-label subdomains are joined for entropy, and edge cases (empty subdomain => length 0, entropy 0, ratios 0). Return a fixed, ordered feature vector with names.
- window.py (only if DECISIONS says M2): F2 features over fixed non-overlapping windows per (host key, registered_domain), with a documented alignment rule and configurable size; plus window statistics (mean/max) of selected F1 features.
- build.py: one function used everywhere to turn records (dataset rows OR agent events) into a feature table; it must refuse forbidden inputs (qtype, response size, TTL, packet size, IP, any process field).
- A FEATURE_VERSION constant; any change bumps it and is recorded in docs/decisions.md.
Tests (mandatory, hand-computed, expected values in comments): entropy of "aaaa" = 0 and "abcd" = 2.0; digit ratio of "a1b2" = 0.5; label count; empty subdomain; a qname taken from a real agent event fixture and the same qname as a dataset row produce IDENTICAL feature vectors; window stats on a 4-event toy window.
```
**ตรวจเอง:** คำนวณ feature ของชื่อตัวอย่าง 3 ชื่อด้วยมือเทียบกับโค้ด; คนที่ 1 ส่ง event จริงจาก agent มาผ่าน `build.py` แล้วดูว่าค่าสมเหตุสมผล; ทั้งสองคนอธิบายทุก feature ได้

### ขั้น 7: เทรน Random Forest และ baseline (คนที่ 2)
```text
STEP 7 — Training pipeline: grouped split, Random Forest, baselines, model card.

- ml/split.py: split the deduplicated dataset into train/validation/test BY GROUP (key from DECISIONS) with ratios from DECISIONS and a fixed seed, stratified as far as groups allow (e.g. StratifiedGroupKFold or a documented method). Assert no group and no qname appears in more than one split. Save split assignments to data/ with a hash.
- ml/train.py: train RandomForestClassifier on train; tune a SMALL documented grid (n_estimators, max_depth, min_samples_leaf, max_features, class_weight) with grouped cross-validation on train, selecting by PR-AUC; then fit on train and evaluate on validation. Fixed random_state.
- ml/baselines.py: B-rule (entropy+length thresholds chosen on validation), B-LR (scaled Logistic Regression), B-GBM (library per DECISIONS). Same features, same splits.
- Threshold selection on validation only, using the rule in DECISIONS, producing t_med and t_high.
- Save models/rf_<feature_version>_<date>.joblib, its SHA-256, and a model card (Markdown + JSON): dataset + split hashes, class counts per split, features and FEATURE_VERSION, hyperparameters, thresholds, validation metrics, feature importances, library versions, known limitations.
- Do NOT touch the dataset test split in this step.
Tests: split has no leakage on a toy dataset with repeated domains; training is reproducible (same seed => same predictions on a toy set); threshold selection on a hand-made score list gives the expected thresholds (write the expected numbers in comments).
```
**ตรวจเอง:** ตรวจว่าไม่มีโดเมนซ้ำข้ามชุดด้วยตัวเอง; ถ้าผล validation ดีเกินจริง (เช่น ≈1.0) ให้สงสัยการรั่วก่อน; อ่าน feature importance แล้วอธิบายได้ว่าทำไม feature นั้นสำคัญ

### ขั้น 8: Detection และต่อเข้า server (คนที่ 2)
```text
STEP 8 — Detection library and server integration.

- detection/: load the frozen model file once (verify its SHA-256 against config), compute features with features/build.py, predict probability, apply the allowlist post-filter (offline file; shared-hosting suffix list if provided — ask me for it, do not invent it), map to HIGH/MEDIUM/INFO/none exactly as in the context, and build an explanation: p, model version/hash, top-5 feature names+values by global importance, allowlist decision. Pure and deterministic; no I/O during prediction.
- server: after ingestion, run detection (per event for M1; per closed window for M2 if enabled), store alerts in an alerts table including the PROCESS INFO of the triggering event(s) (pid, guid, name, image_path) for display. Process info must not reach the model.
- Measure and log prediction latency per batch (for X6).
- Config in YAML: model path + expected hash, thresholds, allowlist path, window size.
Tests: a fixture model trained on a toy dataset; verdict mapping on crafted probabilities at and around thresholds; allowlisted domain => INFO; process fields present in the alert but absent from the feature vector; wrong model hash => server refuses to start.
```
**ตรวจเอง:** ส่ง event ที่ชื่อดูเหมือนข้อมูลถูกแปลงรูป และชื่อปกติ ดูการแจ้งเตือนว่ามีความน่าจะเป็น ค่า feature และโปรเซสที่ถูกต้อง; ลองแก้ไฟล์โมเดลแล้ว server ต้องไม่ยอมเริ่ม

### ขั้น 9: ตัวสร้างทราฟฟิกและฉากทดสอบ (คนที่ 1)
```text
STEP 9 — Simulators (lab only) and ground-truth writer.

1. sim/exfil_sim.py: from a seed, generate DUMMY payload bytes (never read real files). Encode (base32|hex|base64url), strip padding and lowercase so names are valid DNS labels, split into chunks, send as queries <chunk>.<seq>.<session>.<zone> to the lab server. Enforce DNS limits (label <= 63, name <= 253). Parameters via YAML+CLI: encoding, chunk_bytes, rate_qps, jitter, total_bytes, seed, zone. HARD refusals: zone must end with .test; resolver must be inside the allowed lab subnet from config; refuse otherwise with a clear message.
2. Rate classes fast/medium/slow/low_and_slow: ask me for the numeric rates before choosing.
3. Benign scenario scripts for B3 (developer-like: several lookups), B4 (auto-generated subdomains on a NON-allowlisted lab zone, produced by a script, clearly legitimate by design), B5 (TXT/SPF/DKIM-style lookups), B7 (periodic heartbeat to one name). B1, B2, B6 are produced by real applications/OS: provide a short "how to run this scenario by hand and record its start/end" checklist instead of scripts.
4. sim/session_writer.py: append a ground-truth record per run to data/sessions.yaml with the schema in the context (pid, image_path of the process that ran the scenario, UTC start/end, params, seed, scenario, split). Never overwrite existing records.
5. A lab self-test: the lab server log must be able to reassemble the dummy payload from an exfil_sim run and match the sent bytes (proves the generator works; not a detection feature).
No obfuscation, no disguising, no persistence, no adversarial tuning against the model, no extra capabilities.
Tests: chunking limits, padding removal, validation refusals, seeded determinism, session record schema.
```
**ตรวจเอง:** ชื่อที่ส่งไม่เกินข้อจำกัด DNS และไม่มี `=`, ข้อมูลประกอบกลับตรงต้นฉบับ, ลองสั่งโดเมนที่ไม่ใช่ `.test` ต้องถูกปฏิเสธ

### ขั้น 10: Replay และตัวประเมินผล (คนที่ 2 สำคัญที่สุด)
```text
STEP 10 — Evaluation: dataset test metrics and lab replay (the module that decides whether results are believable).

- ml/evaluate.py: evaluate the FROZEN RF and baselines on the dataset TEST split once: precision, recall, F1, PR-AUC, ROC-AUC, confusion matrix, class counts; refuse to run if the model hash differs from the model card; record in the manifest that the test split was used.
- eval/replay.py: read lab events JSONL + sessions.yaml; run the SAME detection library as the server; emit alerts and per-session outcomes.
- Lab session matching exactly as defined in the context (match by agent_id and registered_domain within [start_utc, end_utc]; also report whether the alert's process matches the ground-truth process; report events/alerts that match no session instead of silently dropping).
- eval/metrics.py: session-level confusion counts, precision, recall, F1, FPR; breakdowns by scenario, rate_class, split; time-to-first-alert and events before first alert; counts behind every cell. Zero-division returns NaN with a flag (never silently 0).
- Discipline: the replay CLI requires an explicit --split; running on split=test requires the frozen model hash and frozen detection config hash (recorded in the manifest); if either changed after test results exist, warn loudly.
- Error export: all false positives/negatives with feature values, probability, process and scenario for manual review.
Tests (mandatory, expected numbers in comments): a 10-session toy example with known TP/FP/FN/TN and expected precision/recall/F1; zero positives predicted (precision undefined); an alert matching no session; two runs on the same inputs produce identical output.
Do not retrain or retune anything in this step.
```
**ตรวจเอง (สำคัญมาก):** คำนวณตัวชี้วัดของตัวอย่างเล็กด้วยมือและเทียบ; ตรวจว่า alert ที่ไม่ตรงเซสชันใดถูกรายงานจริง; ลองเปลี่ยน config หรือโมเดลหลังรัน test แล้วดูว่ามีคำเตือน

### ขั้น 11: Experiment runner และ manifest (คนที่ 2)
```text
STEP 11 — Experiment runner.

configs/x1.yaml ... x6.yaml (x7 optional) with: inputs, split, model path/hash, detection config path, feature groups (for X2 ablation, which retrains on train/validation only with the selected groups), allowlist on/off (X5), windows, seeds.
run_experiment.py writes results/<exp>_<timestamp>/ with metrics.json, breakdown CSVs, errors.csv, alerts, manifest.json (git commit if available, package versions, config copy, input SHA-256, model hash, config hash, seeds). A "reproduce" command re-runs from a manifest and checks metrics match.
X6 (reliability/overhead): a script that compares the agent spool/server events to the Kali lab server JSONL (queries sent vs recorded by agent => event loss), a helper to sample agent CPU%/RAM with psutil during a run (CSV), and a summary of server prediction latency.
Tests: tiny end-to-end run on fixture data in seconds.
```

### ขั้น 12: หน้าแสดงผลการแจ้งเตือน (คนที่ 2, ทำเมื่อผ่านจุดตัดสินใจ)
```text
STEP 12 — Minimal alert view.

Simple server-rendered HTML page (Jinja) listing alerts: time, agent, PROCESS name/path/pid (labelled "source process"), queried name and registered domain, verdict, probability, model version, top feature values, allowlist decision; filter by verdict. No JavaScript frameworks. Also a CLI "alerts" command printing the same. Auth token required. Keep it small.
Tests: page renders from fixture alerts.
```

### ขั้น 13: รายงานและเดโม (ทำร่วมกัน)
```text
STEP 13 — Reporting and demo.

report.py reads results/ and produces Markdown/CSV tables (dataset metrics for RF vs baselines; lab precision, recall, F1, FPR by scenario/rate/allowlist setting), PR curves, feature-importance chart, time-to-alert plots, agent overhead charts (matplotlib), and an error-case summary without raw personal data. Flag cells with fewer than N sessions as unreliable.
Write a demo script/README section: start Kali services, start server with the frozen model, start agent on Windows, run one attack scenario and one benign scenario, show the alert with its probability, feature values and source process. Finish the README with full reproduction steps (including how the model was trained) and the exact versions used.
```

### ขั้น 14 (เสริม): โมเดลเปรียบเทียบเพิ่มเติม
```text
STEP 14 (optional) — Extra comparison model.

Only if I start this step. Option A: a small character-level CNN or LSTM on normalized subdomains (ask before adding a deep-learning dependency), trained on the SAME grouped splits. Option B: Isolation Forest trained on benign rows only. Evaluate exactly like X1 and on the lab test scenarios like X3. Report training cost and prediction latency next to the RF. Do not replace the RF in the server.
```

## 23. รายการตรวจก่อนเชื่อผลลัพธ์

- [ ] เปิดดู dataset จริงและป้ายกำกับด้วยตัวเอง ตรงกับที่ loader ใช้
- [ ] ไม่มีโดเมน/qname เดียวกันอยู่ข้ามชุด train/validation/test (มี test อัตโนมัติ และตรวจด้วยตาอย่างน้อยหนึ่งครั้ง)
- [ ] feature ของชื่อเดียวกันจาก dataset และจาก agent ได้ค่าเท่ากัน (ไม่มี train/serve skew)
- [ ] ไม่มี feature ต้องห้าม (qtype, ขนาดคำตอบ, ข้อมูลโปรเซส ฯลฯ) อยู่ในโมเดล
- [ ] ไฮเปอร์พารามิเตอร์และเกณฑ์เลือกจาก validation เท่านั้น; ชุด test ของ dataset ถูกใช้ครั้งเดียว
- [ ] ไม่มีข้อมูลจาก lab ถูกใช้เทรน; hash ของโมเดลและ config ตรงกับที่ตรึงไว้ก่อนรันฉาก lab ชุด test
- [ ] RF ถูกเทียบกับ baseline ทุกตัวบนข้อมูลชุดเดียวกัน
- [ ] ตรวจเหตุการณ์จริงจาก Sysmon เทียบกับสิ่งที่ agent เก็บ (จำนวนและโปรเซสตรงกัน)
- [ ] ผล isolation PASS ก่อนรันฉากโจมตีทุกครั้ง
- [ ] คำนวณตัวชี้วัดของตัวอย่างเล็กด้วยมือและตรงกับโค้ด
- [ ] ดู false positive และ false negative ด้วยตาและเข้าใจเหตุผลของแต่ละกรณี
- [ ] ผลที่ดีเกินจริง (เช่น precision และ recall ≈ 1.0) ถูกสงสัยก่อน: เช็กการรั่ว, กรณีหลอกง่ายเกินไป, หรือ allowlist ทำให้ผ่านหมด
- [ ] ผลของฉาก A3 และ B4 และผลแบบไม่มี allowlist ถูกรายงานตามจริง ไม่ซ่อน
- [ ] ตัวเลข event loss ของ agent และเวลาทำนายของ server ถูกวัดและรายงาน
- [ ] manifest และ model card ครบ รันซ้ำได้ผลตรงกัน
- [ ] ทั้งสองคนอธิบายโค้ดแกนหลักของตัวเอง และอธิบายได้ว่า Random Forest ตัดสินอย่างไร โดยไม่ต้องเปิด AI

## 24. Prompt ช่วยตรวจแบบสงสัย (ใช้กับ AI รอบใหม่)

```text
You are a skeptical reviewer of a machine-learning security detection evaluation. I will paste code and results from a DNS exfiltration endpoint-agent project that uses a Random Forest trained on a public dataset and evaluated on lab scenarios. Do NOT help me make the numbers look better.
Review for: (1) data leakage between train/validation/test (same domain or qname across splits, duplicates, features computed using the whole dataset before splitting, scaling fitted on all data), (2) hyperparameters, thresholds or allowlists tuned using test data (dataset test split or lab test scenarios), (3) train/serve skew (features computed differently in training and in the server; normalization differences), (4) forbidden features that the endpoint agent cannot observe (qtype, response size, TTL, packet sizes, process fields), (5) circular evaluation (benign traps that pass only because they were added to the allowlist), (6) session matching bugs (time windows, clock skew, unmatched events silently dropped), (7) metrics that mislead under class imbalance or tiny session counts (accuracy, ROC-AUC alone), (8) dataset labeling mistakes or label mapping errors, (9) agent event loss affecting results, (10) privacy or safety violations (data beyond the schema, targets outside .test, any evasion or response actions), (11) claims not supported by computed results.
For each issue: quote the relevant code or number, explain why it matters, and give a concrete test I can run to confirm or refute it. Say explicitly when you cannot tell from what I provided.
```
