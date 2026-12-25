# 01 — สัญญากลาง (Contract) v2.0

> **ไฟล์นี้คือแหล่งความจริงเดียวของรูปแบบข้อมูลที่ทุกบทบาทต้องตรงกัน** ใช้ต่อยอดจากแผนฉบับล่าสุด (`plan_latest.md` ข้อ 6, 7) โดยเพิ่มฟิลด์ความปลอดภัย (ห้าเสา), รูปแบบ API ของแดชบอร์ด, ไฟล์โมเดล และสเปก feature ที่ตรวจด้วยค่าตัวอย่างได้
>
> **เครื่องหมาย:** `[กำหนด]` ตกลงกับอาจารย์ / `[เลือก]` ทีมตัดสินใจ / `[ตรวจสอบ]` ต้องดูของจริงก่อน / `[รอตัดสินใจ Dn]` ดู `00_master_plan_v3.md` ข้อ 4

## 0. กติกาการใช้และการเปลี่ยนสัญญา

1. ทุกบทบาทอ่านไฟล์นี้ก่อนเริ่ม และ**ห้ามแก้เอง** ถ้าต้องการเปลี่ยน ให้เขียนไฟล์ `docs/contract_change_requests/CR-<เลข>-<ชื่อสั้น>.md` (เหตุผล, ฟิลด์ที่เปลี่ยน, บทบาทที่กระทบ) แล้วรอผู้ประสานงาน (คุณหรือผม) อนุมัติ
2. ตัวเลขเวอร์ชัน: `schema_version` (event/batch), `FEATURE_SPEC_VERSION` (ข้อ 7), `API_VERSION` (ข้อ 5) เปลี่ยนเมื่อมีการแก้ที่ไม่เข้ากัน และต้องบันทึกใน `docs/decisions.md`
3. สิ่งที่ยังไม่ยืนยันใส่ `[ตรวจสอบ]` ห้ามเดา โดยเฉพาะฟิลด์ของ Sysmon และคอลัมน์ของ dataset
4. **ข้อมูลโปรเซสใช้แสดงผลเท่านั้น ไม่เข้าโมเดลและไม่เข้ากฎตัดสิน** (ตามแผนล่าสุด ข้อ 7.6) `[รอตัดสินใจ D1]`

5. รูปแบบที่เครื่องตรวจได้อยู่ใน `contract/schemas/*.json` (event, batch, heartbeat, alert, และ `api.schema.json` สำหรับคำตอบทุกเส้นทาง) เรียกผ่าน `common/schema.py` ถ้าข้อความในไฟล์นี้กับ schema ไม่ตรงกัน ให้หยุดและแจ้งผู้ประสานงาน

## 1. Event (หนึ่ง event ต่อหนึ่งการถามชื่อ)

`schema_version: "2.0"` เป็นส่วนขยายของ "1.0" ในแผนล่าสุด (เพิ่ม `seq`, `pf`)

```json
{
  "schema_version": "2.0",
  "event_id": "3f2b9c1e-0000-4000-8000-000000000001",
  "agent_id": "win-vm-01",
  "seq": 1042,
  "ts_utc": "2026-12-07T10:15:30.123Z",
  "source": "sysmon_eid22",
  "dns": {"qname": "mfrggzdfmztwq2lk.exfil-lab.test", "qtype": null, "status": "0"},
  "process": {
    "pid": 4512,
    "guid": "{00000000-0000-0000-0000-000000000000}",
    "image_path": "C:\\Users\\Public\\Documents\\helper.exe",
    "name": "helper.exe",
    "sha256": null
  },
  "pf": {"decision": "pass", "rule": null}
}
```

| ฟิลด์ | ชนิด | กฎ |
|---|---|---|
| `event_id` | UUID v4 string | ไม่ซ้ำ; server กันซ้ำ (I2) |
| `agent_id` | string `[a-z0-9-]{3,32}` | ต้องตรงกับโทเค็น (AU6) |
| `seq` | int ≥ 1 | เพิ่มขึ้นทีละ 1 ต่อ agent เก็บใน state file จึงไม่ย้อนเมื่อรีสตาร์ท (I6) ให้เลขเฉพาะ event ที่จะส่ง (ไม่รวมที่ pre-filter ตัด) เพราะ server นับเลขที่ขาดเป็น event ที่หาย (CR-005) |
| `ts_utc` | ISO-8601 UTC ลงท้าย `Z` มี ms | ใช้เวลาจาก event ไม่ใช่เวลาที่ server รับ (N5) |
| `source` | enum | `sysmon_eid22` \| `dnsclient_etw` (สำรอง `[ตรวจสอบ]`) |
| `dns.qname` | string ≤ 253 | ตามที่เห็น; server ทำ normalize (ข้อ 7.1) |
| `dns.qtype` | string \| null | Sysmon Event 22 ตามที่ผมจำได้ไม่มี qtype จึงเป็น `null` โดยปริยาย `[ตรวจสอบ]` **ห้ามใช้เป็น feature** |
| `dns.status` | string \| null | รหัสสถานะของ query ตามที่ได้รับ `[ตรวจสอบ]` |
| `process` | object \| null | **เป็น `null` ได้** เมื่อ Sysmon ให้ `<unknown process>` (โปรเซสอายุสั้น) ห้ามเดา |
| `process.guid` | string \| null | ใช้เป็นตัวระบุหลัก กัน PID ซ้ำ |
| `process.sha256` | string \| null | เปิดเมื่อทำ F2.5 |
| `pf` | object | ผลของ pre-filter ของ agent (ข้อ 2) |

**ห้ามใส่ใน event:** `QueryResults` (คำตอบ DNS), ชื่อผู้ใช้จริง, command line, เนื้อไฟล์ (C1, C2) ถ้า `image_path` มีชื่อผู้ใช้ ให้ agent แทนส่วน `C:\Users\<ชื่อ>\` ด้วย `C:\Users\<USER>\` ก่อนส่ง `[กำหนด: ตกลงเรื่อง pseudonym]`

## 2. Pre-filter ที่ agent `[รอตัดสินใจ D2]`

อาจารย์พูดว่า agent ส่งเฉพาะเหตุการณ์น่าสงสัย แต่แผนล่าสุดให้ agent ส่งทุก event (DECISIONS: `none`) สัญญาจึงรองรับทั้งสองแบบโดยไม่เปลี่ยนรูปแบบ

- `forward_mode` ใน config ของ agent: `all` (ค่าเริ่มต้น ตามแผนล่าสุด) \| `prefilter`
- กฎ pre-filter แบบหลวม (ทุกค่า `[กำหนด]`, ปรับได้ใน config, ทดลองกวาดค่าในหัวข้อ X8):
  - `PF1` ไม่มีส่วน subdomain (ชื่อคือ registered domain เฉยๆ)
  - `PF2` ความยาว subdomain < `pf_min_sub_len` (เริ่มต้น 6 ตัวอักษร)
  - `PF3` ชื่อลงท้าย `.in-addr.arpa` / `.ip6.arpa` (reverse lookup; ปิดไม่ได้ถ้าต้องการจับ exfil ผ่านโซน arpa ให้ทำเป็นข้อจำกัดในเล่ม)
- `pf.decision` = `pass` หรือ `drop`; `pf.rule` = รหัสกฎที่ตัดสิน
- โหมด `prefilter`: event ที่ `drop` **ไม่ถูกส่ง** แต่นับใน heartbeat (`prefilter_dropped`, แยกตามกฎ)
- โหมด `all`: ส่งทุก event และใส่ `pf` ไว้ด้วยว่ากฎจะตัดสินอย่างไร จึงวัดผลเสียต่อ recall ของ pre-filter ได้ออฟไลน์อย่างแม่นยำ (X8) โดยไม่ต้องรันสองรอบ
- **ห้ามใช้ allowlist ตัด event ที่ agent** (ผู้โจมตีใช้โดเมนใน allowlist ได้) allowlist ทำที่ server เป็น post-filter เท่านั้น

## 3. Batch และการส่ง

```json
{
  "schema_version": "2.0",
  "agent_id": "win-vm-01",
  "batch_seq": 217,
  "ts_sent_utc": "2026-12-07T10:15:35.000Z",
  "chain_head": "<sha256 hex ของบรรทัด spool ล่าสุดใน batch>",
  "agent_version": "0.1.0",
  "config_sha256": "<sha256 ของไฟล์ config agent>",
  "events": [ ]
}
```

`POST /v1/events` header:
- `Authorization: Bearer <โทเค็นเฉพาะ agent>` (AU1)
- `X-Signature: sha256=<hex>` = HMAC-SHA256(`hmac_key` ของ agent, **raw body ที่ส่งจริง**) server ตรวจบนไบต์ดิบก่อน parse JSON และเทียบด้วย `hmac.compare_digest` (I3) `[รอตัดสินใจ D7: HMAC อย่างเดียว / + TLS]`
- `Content-Type: application/json`; ขนาด body สูงสุด `max_body_bytes` (เริ่มต้น 1 MiB) (A5)

**กติกา**
- ส่งเรียงลำดับ **ทีละ batch** รอตอบรับก่อนส่งถัดไป
- `batch_seq` เพิ่มขึ้นทีละ 1 เมื่อเป็น batch ใหม่; ส่งซ้ำ batch เดิมต้องใช้ `batch_seq` และเนื้อหา**เหมือนเดิมทุกไบต์** ยกเว้นกรณี `stale_timestamp` ข้อถัดไป
- batch ที่ค้างนาน (CR-004): ถ้า server ตอบ 400 รหัส `stale_timestamp` ให้ agent ใส่ `ts_sent_utc` ใหม่แล้วเซ็นใหม่ โดยใช้ `batch_seq` และ `events` **ชุดเดิม** แล้วส่งอีกครั้ง ห้ามทิ้ง event; ถ้ายังได้ `stale_timestamp` อีก แปลว่านาฬิกาไม่ตรง ให้บันทึก log และ retry ตาม backoff ต่อไป
- server: เวลา `ts_sent_utc` ต้องห่างจากนาฬิกา server ไม่เกิน ±`replay_window_s` (เริ่มต้น 300) (AU7) เกินกว่านั้น ⇒ 400 `stale_timestamp` และไม่เก็บอะไร; `batch_seq` เดิม + `events` เดิม ⇒ ตอบ `duplicate` โดยไม่ประมวลผลซ้ำ; `batch_seq` เดิมแต่ `events` ต่าง หรือย้อนหลัง ⇒ 409 ("เดิม" เทียบจาก `events` ทั้งชุดรวมลำดับ ไม่ใช่ทั้ง body)
- retry: exponential backoff + jitter (A3) ไม่ทิ้ง event; event ค้างอยู่ใน spool

**ตอบกลับ**
```json
{"status":"accepted","batch_seq":217,"accepted":48,"duplicate_events":2,
 "rejected":[{"event_id":"...","reason":"qname_too_long"}],"server_time_utc":"2026-12-07T10:15:35.210Z"}
```
`status` ∈ `accepted` \| `duplicate`

`reason` ∈ `unknown_schema_version` \| `qname_too_long` \| `bad_timestamp` \| `agent_id_mismatch` \| `schema_invalid` event ที่ผิดถูกปฏิเสธทีละตัว batch ที่เหลือยังรับ agent จึงต้อง**ตัด**ข้อความโปรเซสให้ไม่เกินความยาวใน schema (`image_path` 1024, `name` 255) ก่อนส่ง ห้ามทิ้ง event เพราะพาธยาว

| HTTP | ความหมาย |
|---|---|
| 200 | รับแล้ว (รวมกรณี duplicate) |
| 400 | schema/validation ผิดทั้ง batch (ใส่เหตุผล) หรือ `stale_timestamp` (เซ็นใหม่แล้วส่งซ้ำได้) |
| 401 | โทเค็นขาด/ผิด หรือ HMAC ไม่ตรง |
| 403 | `agent_id` ไม่ตรงโทเค็น หรือยังไม่ลงทะเบียน (AU5, AU6) |
| 409 | `batch_seq` ชนหรือย้อน |
| 413 | body ใหญ่เกิน |
| 429 | ถี่เกิน มี `Retry-After` |
| 503 | server ไม่พร้อม (agent ต้อง retry) |

**Spool (ฝั่ง agent):** JSONL หมุนตามขนาด แต่ละบรรทัดมี `prev_hash` และ `hash` (SHA-256 ของบรรทัดก่อน + เนื้อหา) เป็นห่วงโซ่ตรวจการลบ/แก้ (I4) ห่วงโซ่นี้ **ตรวจพบการแก้ แต่ไม่ใช่หลักฐานเด็ดขาด** เพราะผู้ที่แก้ได้ก็คำนวณห่วงโซ่ใหม่ได้ เว้นแต่ `chain_head` ถูกส่งไป server แล้ว

## 4. Heartbeat

`POST /v1/heartbeat` เซ็นและยืนยันตัวตนแบบเดียวกับ batch

```json
{"schema_version":"2.0","agent_id":"win-vm-01","agent_version":"0.1.0","ts_utc":"...",
 "uptime_s":3600,"forward_mode":"all","spool_bytes":120394,
 "events_collected":1200,"events_sent":1190,"events_retried":6,"events_dropped":0,
 "prefilter_dropped":{"PF1":0,"PF2":0,"PF3":0},
 "cpu_pct":1.2,"rss_mb":48.0,"chain_head":"...","gap_events":0,"config_sha256":"..."}
```
ตอบกลับ (CR-005): 200 `{"status":"accepted","server_time_utc":"..."}` โดย `status` ∈ `accepted` \| `duplicate`; รหัสผิดพลาดเหมือน `POST /v1/events` แต่ไม่มี 409
- `ts_utc` ต้องห่างจากนาฬิกา server ไม่เกิน ±`replay_window_s` ไม่งั้นตอบ 400 `stale_timestamp`
- heartbeat ที่ `ts_utc` ไม่ใหม่กว่าอันล่าสุด ⇒ `duplicate` และ**ไม่นับว่า agent ยังทำงาน** (กันการส่ง heartbeat เก่าซ้ำเพื่อปิดบัง agent ที่เงียบ)
- โควตาความถี่แยกจากของ batch

server ถือว่า agent "เงียบ" เมื่อไม่มี heartbeat ใหม่เกิน `agent_silent_after_s` (เริ่มต้น 120) นับจากเวลาที่ server รับ (A7) การส่ง batch ไม่นับเป็น heartbeat

## 5. API ฝั่งแดชบอร์ด (`API_VERSION = "1"`)

ทั้งหมดต้องล็อกอิน (cookie session) ผูกกับ IP ของเครือข่าย lab (AU3, C9) ตอบเป็น JSON; ข้อความที่มาจากภายนอก (qname, ชื่อโปรเซส, พาธ) **เป็นข้อมูลที่ผู้โจมตีควบคุมได้** ต้อง escape ตอนแสดง (I8)

| Method + Path | ใช้ทำอะไร |
|---|---|
| `POST /auth/login`, `POST /auth/logout` | เข้า/ออกระบบ (ไม่มีรหัสผ่านเริ่มต้น) |
| `GET /api/v1/summary?since=<iso>` | จำนวนแจ้งเตือนตามระดับ, จำนวน event, agent ที่ออนไลน์/เงียบ, โมเดลที่ใช้ |
| `GET /api/v1/alerts?since=&severity=&agent_id=&registered_domain=&status=&limit=&cursor=` | รายการแจ้งเตือน (แบ่งหน้า) |
| `GET /api/v1/alerts/{alert_id}` | รายละเอียดและหลักฐาน |
| `POST /api/v1/alerts/{alert_id}/triage` | ผู้วิเคราะห์ตั้งสถานะ + หมายเหตุ (บันทึก audit log) |
| `GET /api/v1/incidents?since=&limit=` | กลุ่มแจ้งเตือนที่เกี่ยวกัน (ข้อ 6.2) `[เลือก]` |
| `GET /api/v1/agents` | สถานะ agent: heartbeat ล่าสุด (เวลา server), เงียบหรือไม่, spool, ช่องว่าง, pre-filter โดย `gap_events` = ค่าที่มากกว่าระหว่างที่ agent รายงานกับจำนวน `seq` ที่ server ไม่เคยได้รับ (สองค่าซ้อนกัน จึงไม่บวก, CR-005) |
| `GET /api/v1/model` | โมเดลที่ใช้งาน: `model_id`, sha256, วันที่เทรน, FEATURE_SPEC_VERSION, เกณฑ์, สรุปผลบน validation |
| `GET /api/v1/audit?since=&limit=` | audit log (เฉพาะบทบาท admin) `[เลือก]` |
| `GET /v1/health` | สุขภาพ server (ไม่ต้องล็อกอิน ไม่เปิดข้อมูลใดๆ) |

รูปแบบข้อผิดพลาดทุกเส้นทาง: `{"error":{"code":"...","message":"..."}}`

**ข้อความของ login, triage และ audit (CR-006):**
- `POST /auth/login` ส่ง `{"username":"...","password":"..."}` ⇒ 200 `{"username":"...","role":"analyst"|"admin"}` และตั้ง cookie `session` (HttpOnly, SameSite=Strict); ผิดไม่ว่ากรณีใด ⇒ 401 `login_failed` โดยไม่บอกว่าส่วนไหนผิด; เกิน 5 ครั้งต่อที่อยู่เครื่อง (จากนั้นนาทีละ 5) ⇒ 429 `rate_limited` พร้อม `Retry-After`
- session หมดเมื่อไม่ได้ใช้ 30 นาที, ครบ 8 ชั่วโมง หรือเปลี่ยนรหัสผ่าน
- `POST /auth/logout` ⇒ 200 `{"status":"ok"}` แม้ไม่มี session
- `POST .../triage` ส่ง `{"status":"...","note":"..."|null}` ต้องมีทั้งสองช่อง; `note` ยาวไม่เกิน 2000 อักขระและแทนที่ของเดิม (ของเดิมอยู่ใน audit log) ⇒ ตอบ alert ที่แก้แล้ว
- `GET /api/v1/audit` ⇒ `{"entries":[{"id","at_utc","actor","action","detail"}],"next_cursor"}` และรับ `cursor`
- ถ้าไม่ส่ง `since`: `summary`, `incidents`, `audit` ใช้ 24 ชั่วโมงล่าสุด ส่วน `alerts` ตอบทั้งหมด
- ถ้าไม่ได้เริ่มตรวจจับ: `model` ใน summary เป็น `null` และ `GET /api/v1/model` ตอบ 503 `model_unavailable`
- รหัสอื่น: 401 `not_logged_in`, 403 `admin_only`, 403 `wrong_origin` (คำขอจากหน้าเว็บอื่น), 404 `not_found`, 415 `json_required`

## 6. Alert

### 6.1 วัตถุ alert

มี 2 ชนิด แยกด้วย `kind` (CR-003):
- `query`: หนึ่ง alert ต่อหนึ่ง event ที่ผ่านเกณฑ์ของโมเดล (แผนล่าสุด ข้อ 7.3)
- `window`: หนึ่ง alert ต่อ `(agent_id, registered_domain, หน้าต่างเวลา, ระดับ)` จากกฎ M2 (`docs/M2_design.md`)

ตัวอย่างชนิด `query`:

```json
{
  "kind": "query",
  "alert_id": "a-000123",
  "created_utc": "2026-12-07T10:15:30.400Z",
  "severity": "HIGH",
  "status": "new",
  "agent_id": "win-vm-01",
  "event_id": "3f2b9c1e-0000-4000-8000-000000000001",
  "qname": "mfrggzdfmztwq2lk.exfil-lab.test",
  "registered_domain": "exfil-lab.test",
  "p_exfil": 0.97,
  "allowlisted": false,
  "top_features": [{"name":"sub_entropy","value":3.5},{"name":"sub_len","value":16}],
  "window": null,
  "scoring": {
    "scorer": "rf",
    "model_id": "rf_fs1.0_20261207",
    "model_sha256": "<hex>",
    "feature_spec_version": "1.0",
    "detection_config_sha256": "<hex>",
    "engine_version": "0.1.0"
  },
  "source_process": {"pid": 4512, "guid": "{...}", "name": "helper.exe",
                    "image_path": "C:\\Users\\<USER>\\...\\helper.exe", "tags": ["user_writable_path"]},
  "triage": {"by": null, "at": null, "note": null}
}
```
- `severity`: `HIGH` \| `MEDIUM` \| `INFO`; `status`: `new` \| `ack` \| `false_positive` \| `true_positive`
- ชนิด `window`: `event_id`, `qname`, `p_exfil`, `top_features`, `source_process` เป็น `null` และ `window` เป็น `{window_s, start_utc, volume, flagged, level, truncated, example_qnames[≤5], processes[≤5]}` โดย `level` คือระดับตามกฎก่อนลดระดับ (ช่วงที่ `m2_high_enabled: false` alert ที่ `level` เป็น `HIGH` มี `severity` เป็น `MEDIUM`) และ `processes` ใช้แสดงผลเท่านั้น
- `scorer`: `rf` (โมเดลหลัก) \| `window_rule` (M2; ช่องของโมเดลยังต้องใส่ เพราะ `flagged` มาจากโมเดล) \| `rule` (baseline B-rule เมื่อรันเปรียบเทียบ) ทุก alert ต้องมี `scoring` ครบ (I7, N2)
- `source_process.tags` คำนวณที่ server เป็น**ข้อมูลช่วยอ่านเท่านั้น** (เช่น `user_writable_path`, `first_seen`) ไม่กระทบ `severity` `[รอตัดสินใจ D1]`
- **การตั้ง `status` โดยผู้วิเคราะห์ไม่ถูกส่งกลับไปเทรนโมเดลโดยอัตโนมัติ** (กันข้อมูลเทรนถูกปนเปื้อน M3)

### 6.2 Incident (มุมมองรวมสำหรับแดชบอร์ด) `[เลือก]`
โมเดลต่อ query ทำให้มีแจ้งเตือนจำนวนมากจากการโจมตีครั้งเดียว แดชบอร์ดจึงจัดกลุ่ม alert ที่มี `(agent_id, registered_domain)` เดียวกัน และห่างกันไม่เกิน `incident_gap_s` (เริ่มต้น 120) เป็น incident: `{incident_id, agent_id, registered_domain, first_utc, last_utc, alert_count, max_severity, processes[]}` เป็นการจัดกลุ่มเพื่อแสดงผลเท่านั้น ไม่ใช่ตัวตัดสินและไม่เข้าการประเมินผลของแผน

## 7. Feature spec (`FEATURE_SPEC_VERSION = "1.0"`)

> ปรับจากรายการ F1 ในแผนล่าสุด ให้ **คำนวณจาก subdomain เท่านั้น** เหตุผล: ใน dataset จำนวนมากโดเมนปลายทางของการโจมตีเป็นโดเมนเดียวหรือไม่กี่โดเมน (เช่น CIC ใช้โดเมนเดียวตามหน้า dataset) ถ้าใส่ feature ที่ขึ้นกับตัว registered domain (เช่น ความยาวชื่อเต็ม, SLD) โมเดลจะ "จำชื่อโดเมน" แทนที่จะเรียนรู้รูปแบบข้อมูลที่ถูกเข้ารหัส และใช้ไม่ได้เมื่อโดเมนเปลี่ยน ให้ data role ตรวจและยืนยันกับ dataset จริงก่อน `[ตรวจสอบ]`

### 7.1 Normalize และการแยกส่วน
0. ชื่อจาก event ของ agent เป็นข้อความ ให้ server แปลงเป็น**หนึ่งอักขระต่อหนึ่งไบต์ที่ส่งจริง**ก่อนทุกขั้น: `qname.encode("utf-8").decode("latin-1")` (`common.domain.wire_name`, CR-001) ชื่อที่เป็น ASCII ไม่เปลี่ยน ชื่อที่อ่านจาก PCAP อยู่ในรูปนี้แล้ว ห้ามแปลงซ้ำ `registered_domain` ที่บันทึกและใช้เทียบเป็นรูปไบต์ ส่วน `qname` และ `example_qnames` ในแจ้งเตือนแสดงข้อความเดิม ตัวอย่าง: `contract/fixtures/non_ascii_names.json`
1. ตัดช่องว่าง, แปลงเป็นตัวพิมพ์เล็ก, ตัด `.` ท้ายชื่อ
2. `registered_domain` ด้วย `common/domain.py`: ใช้ public suffix list แบบ**ออฟไลน์** (snapshot ตรึงเวอร์ชันและบันทึก hash) + กฎพิเศษ: ชื่อที่ลงท้าย `.test` ให้ถือ `x.test` เป็น TLD จึง registered domain = สองป้ายสุดท้าย (เช่น `exfil-lab.test`)
3. `sub` = ส่วนของ qname ทางซ้ายของ registered domain (ไม่รวมจุดคั่น); ถ้า qname เท่ากับ registered domain ⇒ `sub = ""`
4. ค่าต่อไปนี้ในสเปกนับ**อักขระของ `sub` โดยไม่นับจุด** ยกเว้นที่ระบุ ให้ `n` = จำนวนอักขระดังกล่าว; ถ้า `n = 0` ทุก feature = 0 และโมเดลไม่ถูกเรียก (ถือว่าไม่ใช่ candidate)

### 7.2 รายการ feature (ลำดับคงที่ ชื่อคงที่)

| # | ชื่อ | นิยาม |
|---|---|---|
| 1 | `sub_len` | ความยาวของ `sub` **รวมจุด** |
| 2 | `sub_num_labels` | จำนวน label ใน `sub` |
| 3 | `max_label_len` | ความยาว label ที่ยาวที่สุดใน `sub` |
| 4 | `mean_label_len` | ค่าเฉลี่ยความยาว label ใน `sub` |
| 5 | `sub_entropy` | Shannon entropy (log2) ของการกระจายอักขระใน `sub` (bit/ตัวอักษร); ถ้าค่าเป็น -0.0 ให้เป็น 0.0 |
| 6 | `digit_ratio` | จำนวนตัวเลข / n |
| 7 | `alpha_ratio` | จำนวนตัวอักษร a–z / n |
| 8 | `other_ratio` | `1 − digit_ratio − alpha_ratio` (เช่น `-`, `_`) |
| 9 | `hex_ratio` | จำนวนอักขระใน `0-9a-f` / n |
| 10 | `vowel_ratio` | จำนวน `aeiou` / จำนวนตัวอักษร (0 ถ้าไม่มีตัวอักษร) |
| 11 | `longest_digit_run` | ช่วงตัวเลขติดกันที่ยาวที่สุด (ข้ามจุด) |
| 12 | `longest_consonant_run` | ช่วงพยัญชนะติดกันที่ยาวที่สุด (ตัวอักษรที่ไม่ใช่สระ; ตัวเลขทำให้ช่วงขาด) |
| 13 | `unique_char_ratio` | จำนวนอักขระไม่ซ้ำ / n |
| 14 | `charset_hex` | 1 ถ้าทุกอักขระอยู่ใน `0-9a-f` |
| 15 | `charset_base32` | 1 ถ้าทุกอักขระอยู่ใน `a-z2-7` |
| 16 | `charset_b64url` | 1 ถ้าทุกอักขระอยู่ใน `a-z0-9-_` (หลัง lowercase; ข้อมูลตัวพิมพ์ใหญ่ถูกทิ้ง ซึ่งเป็นข้อจำกัดต้องรายงาน) |

**ห้ามเป็น input ของโมเดล:** `qtype`, ขนาดคำตอบ, TTL, ขนาดแพ็กเก็ต, IP, ทุกฟิลด์ใน `process`, `agent_id`, ตัว registered domain และ feature ใดที่คำนวณจากมัน `build.py` ต้องปฏิเสธ input เหล่านี้

**สัญญาณของ M2 (CR-003, ใช้จริง):** ต่อ `(agent_id, registered_domain, หน้าต่าง)`: `V` = ผลรวม `sub_len` ของ sub ที่**ไม่ซ้ำ**, `F` = จำนวน sub ที่ไม่ซ้ำซึ่งคะแนน M1 ≥ `t_med` หน้าต่างไม่ซ้อนทับ เริ่มที่ epoch ใช้เวลาของ event คำนวณด้วย `features/window.py` เท่านั้น ไม่ใช่ input ของโมเดล และไม่เปลี่ยน `FEATURE_SPEC_VERSION`

**Window features แบบเดิม (สงวนไว้ ยังไม่ใช้):** ต่อ `(agent_id หรือ source_host, registered_domain)` ในหน้าต่างไม่ซ้อนทับ `window_s` (เริ่มต้น 60): `q_count`, `unique_sub_count`, `unique_ratio`, `sum_sub_len`, `iat_mean`, `iat_std`, `repeat_ratio` และสถิติ mean/max ของ feature 5, 1, 9 ในหน้าต่าง กฎจัดแนวหน้าต่าง (เริ่มที่ epoch ปัดลงตาม `window_s`) ต้องตรงกันทั้งตอนเทรนและตอนใช้ `[ตรวจสอบ: dataset มีเวลาต่อ query และเครื่องต้นทางหรือไม่]`

### 7.3 ค่าตัวอย่างสำหรับตรวจ (golden) — คำนวณและตรวจด้วยมือแล้ว

ไฟล์ `contract/fixtures/feature_golden.json` ต้องมีอย่างน้อยกรณีเหล่านี้ และทั้ง `ml/` กับ `detection/` ต้องผ่านเทสต์เดียวกัน (M5, S19)

```json
[
 {"qname":"mfrggzdfmztwq2lk.exfil-lab.test","registered_domain":"exfil-lab.test","sub":"mfrggzdfmztwq2lk",
  "features":{"sub_len":16,"sub_num_labels":1,"max_label_len":16,"mean_label_len":16.0,"sub_entropy":3.5,
   "digit_ratio":0.0625,"alpha_ratio":0.9375,"other_ratio":0.0,"hex_ratio":0.25,"vowel_ratio":0.0,
   "longest_digit_run":1,"longest_consonant_run":13,"unique_char_ratio":0.75,
   "charset_hex":0,"charset_base32":1,"charset_b64url":1}},
 {"qname":"www.example.com","registered_domain":"example.com","sub":"www",
  "features":{"sub_len":3,"sub_num_labels":1,"max_label_len":3,"mean_label_len":3.0,"sub_entropy":0.0,
   "digit_ratio":0.0,"alpha_ratio":1.0,"other_ratio":0.0,"hex_ratio":0.0,"vowel_ratio":0.0,
   "longest_digit_run":0,"longest_consonant_run":3,"unique_char_ratio":0.3333,
   "charset_hex":0,"charset_base32":1,"charset_b64url":1}},
 {"qname":"example.com","registered_domain":"example.com","sub":"",
  "features":{"sub_len":0,"sub_num_labels":0,"max_label_len":0,"mean_label_len":0.0,"sub_entropy":0.0,
   "digit_ratio":0.0,"alpha_ratio":0.0,"other_ratio":0.0,"hex_ratio":0.0,"vowel_ratio":0.0,
   "longest_digit_run":0,"longest_consonant_run":0,"unique_char_ratio":0.0,
   "charset_hex":0,"charset_base32":0,"charset_b64url":0}},
 {"qname":"4a7f9c21b3e05d88aa10.c2.exfil-lab.test","registered_domain":"exfil-lab.test","sub":"4a7f9c21b3e05d88aa10.c2",
  "features":{"sub_len":23,"sub_num_labels":2,"max_label_len":20,"mean_label_len":11.0,"sub_entropy":3.7888,
   "digit_ratio":0.5909,"alpha_ratio":0.4091,"other_ratio":0.0,"hex_ratio":1.0,"vowel_ratio":0.4444,
   "longest_digit_run":2,"longest_consonant_run":1,"unique_char_ratio":0.6818,
   "charset_hex":1,"charset_base32":0,"charset_b64url":1}}
]
```
เทียบค่าเป็นทศนิยม 4 ตำแหน่ง (`abs diff ≤ 5e-5`) ตัวอย่างที่ 1 ตรวจมือ: 16 อักขระ, เลข `2` หนึ่งตัว (1/16 = 0.0625), อักขระใน hex คือ `f,d,f,2` (4/16 = 0.25), `mfrggzdfmztwq` เป็นพยัญชนะติดกัน 13 ตัวก่อนถึง `2`, อักขระไม่ซ้ำ 12 ตัว (12/16 = 0.75)

## 8. ไฟล์โมเดลและ manifest

```
models/<model_id>/
  model.joblib
  manifest.json
  model_card.md
```
`model_id` = `<algo>_fs<FEATURE_SPEC_VERSION>_<YYYYMMDD>` เช่น `rf_fs1.0_20261207`

```json
{
  "model_id": "rf_fs1.0_20261207",
  "created_utc": "...",
  "algorithm": "RandomForestClassifier",
  "feature_spec_version": "1.0",
  "feature_names": ["sub_len", "...ตามลำดับข้อ 7.2"],
  "thresholds": {"t_med": 0.5, "t_high": 0.9},
  "training_data": [{"name":"GraphTunnel-DNS-Tunnel-Datasets","version_or_date":"...","files_sha256":"...",
                      "rows":{"train":0,"val":0,"test":0},"license_note":"..."}],
  "split": {"group_key":"registered_domain","seed":1234,"assignment_sha256":"..."},
  "library_versions": {"python":"...","scikit-learn":"...","numpy":"...","joblib":"..."},
  "model_sha256": "<hex ของ model.joblib>",
  "notes": "ค่าตัวเลขข้างบนเป็นตัวอย่างโครง ไม่ใช่ผลจริง"
}
```
- server ต้องมี `configs/detection.yaml` ที่ตรึง `model_id` และ `model_sha256` ที่คาดไว้ (commit โดยมนุษย์) ถ้าไฟล์หรือ manifest ไม่ตรง **ต้องไม่เริ่มทำงานตรวจจับ** และบันทึก audit (M1; ตรงกับ prompt ขั้น 8 ของแผนล่าสุด)
- ไฟล์ `.joblib` คือ pickle การโหลดไฟล์ที่ถูกแก้ **รันโค้ดได้** จึงต้องตรวจ hash **ก่อน**โหลด และไม่โหลดไฟล์จากที่ที่ผู้อื่นเขียนได้ `[รอตัดสินใจ D9: คง joblib+hash หรือส่งออกเป็น ONNX]`
- ทุกเครื่องที่โหลดโมเดลต้องใช้ scikit-learn เวอร์ชันเดียวกับใน manifest

## 9. Config ที่ต้องมี (ชื่อไฟล์คงที่)

| ไฟล์ | เจ้าของ | เนื้อหา |
|---|---|---|
| `configs/agent.yaml` | agent | `agent_id`, `forward_mode`, `pf_min_sub_len`, ที่อยู่ server, batch size/เวลา, ขนาด spool สูงสุด + พฤติกรรมเมื่อเต็ม, ที่เก็บโทเค็น/คีย์ (ไฟล์สิทธิ์จำกัด ไม่ใส่ค่าในไฟล์นี้) |
| `configs/server.yaml` | server | พอร์ต, IP ที่ผูก, `max_body_bytes`, `replay_window_s`, rate limit, `agent_silent_after_s`, ที่เก็บ DB/log, รายชื่อ agent ที่ลงทะเบียน (hash ของโทเค็น) |
| `configs/detection.yaml` | server + data_model | path/hash ของโมเดล, `manifest_sha256`, `t_med`, `t_high`, path allowlist, `incident_gap_s`, และของ M2: `windows_s` (600, 3600), `v_min`, `f_min`, `m2_high_enabled` (เริ่มต้น `false`), `max_names_per_window`, `max_names_per_agent` |
| `configs/allowlist.txt` | data_model | โดเมนที่น่าเชื่อถือ (ออฟไลน์) ที่มาและวันที่ใน `docs/decisions.md` `[ตรวจสอบ: เงื่อนไขการใช้รายชื่อ]` |
| `data/sessions.yaml` | devops (เขียนโดย sim) | ground truth ฉากใน lab รูปแบบตามแผนล่าสุด ข้อ 9.5 |

## 10. Log และ audit

- audit log ของ server เป็น**เพิ่มได้อย่างเดียว** (append-only): การรับ/ปฏิเสธ batch (agent, batch_seq, ผล, เหตุผล), การเข้าใช้และ triage ของแดชบอร์ด, การเปลี่ยน config/allowlist/โทเค็น/โมเดล (N1, N6)
- ห้ามบันทึกโทเค็น, hmac_key, รหัสผ่าน หรือ body เต็มของ batch ลง log (C3, C8)

## 11. โครงโฟลเดอร์และความเป็นเจ้าของ

ใช้โครงจาก Master Prompt ของแผนล่าสุด (`plan_latest.md` ข้อ 20) และเพิ่ม `dashboard/`, `scripts/`, `reviews/`

| โฟลเดอร์ | เจ้าของ | อ่านได้ | แก้ได้ |
|---|---|---|---|
| `common/`, `contract/`, `docs/contract_change_requests/` | **ผู้ประสานงาน** | ทุกบทบาท | เฉพาะผู้ประสานงานตามคำขอเปลี่ยนที่อนุมัติ |
| `features/`, `ml/`, `models/`, `eval/` (ส่วน `ml/evaluate`, metrics) | data_model | ทุกบทบาท | data_model |
| `agent/`, `sim/` | agent | ทุกบทบาท | agent |
| `server/`, `detection/` | server | ทุกบทบาท | server |
| `dashboard/` | dashboard | ทุกบทบาท | dashboard |
| `lab/`, `scripts/`, `configs/` (ส่วนรวม, ยกเว้นไฟล์ที่ข้อ 9 ระบุเจ้าของอื่น), `tests/e2e/`, `eval/replay.py`, `eval/run_experiment.py`, `eval/report.py`, `.github/` | devops | ทุกบทบาท | devops |
| `reviews/` | security_review | ทุกบทบาท | security_review (เขียนรายงานเท่านั้น ไม่แก้โค้ดของคนอื่น) |

**หมายเหตุ:** `features/` คือโค้ดที่ทั้ง `ml/` และ `detection/` เรียกใช้ data_model เป็นเจ้าของ และ server ห้ามสร้าง feature เอง ต้อง import เท่านั้น

## 12. ชุดทดสอบข้ามบทบาทที่ต้องมี (ผู้ประสานงานเขียนก่อนปล่อยงาน)

1. `contract/fixtures/` — event ตัวอย่าง 6 แบบจากแผนล่าสุด ขั้น 1 (ปกติ, ชื่อยาวแบบเข้ารหัส, ไม่มี qtype, เวลาเสีย, ฟิลด์ใหญ่เกิน, schema ไม่รู้จัก) + ตัวอย่าง `process: null`, `pf.drop`
2. `contract/fixtures/feature_golden.json` — ข้อ 7.3
3. `contract/schemas/*.json` — JSON Schema ของ event, batch, heartbeat, alert
   และ `contract/fixtures/api/*.json` — ตัวอย่างคำตอบของทุกเส้นทางในข้อ 5 (summary, alerts, alert detail, incidents, agents, model) ใช้โดยแดชบอร์ดและเทสต์ของ server
4. `tests/e2e/test_walking_skeleton.py` — agent จำลองส่ง batch ที่เซ็นแล้ว ⇒ server ⇒ alert ⇒ `GET /api/v1/alerts` (ใช้โมเดลจิ๋วที่เทรนจากข้อมูลปลอม ไม่ใช่ผลจริง)

## 13. จุดที่ยังเปิด

| รหัส | เรื่อง | ค่าเริ่มต้นในสัญญา |
|---|---|---|
| D1 | โปรเซสเข้าโมเดล/กฎตัดสินหรือไม่ | ไม่ (แสดงผลเท่านั้น) |
| D2 | pre-filter ที่ agent | รองรับทั้งสองโหมด ค่าเริ่มต้น `all` |
| D7 | HMAC อย่างเดียว หรือ + TLS | HMAC (+ TLS ถ้าทำ F3.4) |
| D9 | รูปแบบไฟล์โมเดล | joblib + hash |
| — | `qtype`, `status` จาก Sysmon | `[ตรวจสอบ]` จากตัวอย่างจริง |
| — | คอลัมน์ของ dataset ตรงกับ feature spec | `[ตรวจสอบ]` ใน prompt ขั้น 5 |
