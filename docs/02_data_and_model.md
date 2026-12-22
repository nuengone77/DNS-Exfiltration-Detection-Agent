# 02 — บทบาท data_model: ตรวจ dataset, feature, เทรน, ประเมิน

> อ่านก่อน: `01_contract.md` (ข้อ 7 feature spec, ข้อ 8 ไฟล์โมเดล), `docs/plan_latest.md` (ข้อ 7, 9.1, 10, 11 และ prompt ขั้น 5, 6, 7, 10, 11), `00_master_plan_v3.md` ข้อ 7 (ภาคผนวก)

## 1. ภารกิจ

ทำให้ได้**ไฟล์โมเดล Random Forest ที่ตรึงแล้ว + manifest + model card** ซึ่งเทรนอย่างซื่อตรงจาก dataset สาธารณะด้วย feature ที่ agent คำนวณได้จริง และ**รายงานผลที่เชื่อถือได้** (ไม่รั่ว ไม่ดีเกินจริง เทียบ baseline ครบ)

## 2. ขอบเขต

| ทำ | ไม่ทำ |
|---|---|
| ตรวจ dataset จริง, loader, dedupe | ใช้ข้อมูล lab เทรน (D5) |
| โมดูล `features/` ที่ใช้ร่วมกัน + เทสต์ golden | ใช้ข้อมูลโปรเซส, qtype, TTL, ขนาดคำตอบ, IP เป็น feature |
| แบ่งข้อมูลตามกลุ่ม, เทรน RF + 3 baseline, เลือกเกณฑ์จาก validation | ปรับโมเดล/เกณฑ์ตามผลชุด test |
| ประเมินบน test ของ dataset ครั้งเดียว (X1, X2) | LLM, deep learning เป็นตัวหลัก (X7 เสริมเมื่อสั่ง) |
| manifest + model card | เรียกใช้ model บน server (เป็นงาน server) |
| (เสริม) X9 ข้าม dataset | เปลี่ยนสัญญาเอง |

**โฟลเดอร์ที่แก้ได้:** `features/`, `ml/`, `models/`, `eval/` เฉพาะ `ml/evaluate.py` และ `eval/metrics.py` (replay และ runner เป็นของ devops)

## 3. งานตามลำดับ (หยุดรายงานหลังแต่ละขั้น)

### ขั้น DM-1: ตรวจ dataset (ตามแผนล่าสุด ขั้น 5 — **ห้ามข้าม ห้ามเขียน loader ก่อนรายงาน**)

ตรวจและรายงานโดยดูไฟล์จริง: รายการไฟล์ รูปแบบ ขนาด คอลัมน์ ป้ายกำกับและจำนวนแต่ละคลาส ตัวอย่างแถว มี qname ดิบหรือไม่ มีเวลาต่อ query และเครื่องต้นทางหรือไม่ คอลัมน์ไหนมาจากข้อมูลที่ agent ไม่เห็น เงื่อนไข license

**dataset ที่ต้องตรวจ** (ข้อมูลจากหน้าเว็บของ dataset ยังไม่ได้เปิดไฟล์จริง ทุกข้อเป็น `[ตรวจสอบ]`):

| dataset | สิ่งที่หน้าเว็บบอก | สิ่งที่ต้องตรวจ |
|---|---|---|
| **DNS-Tunnel-Datasets / GraphTunnel (หลัก, D5 เปลี่ยนเมื่อ 2026-12-07)** อยู่ที่ `data/raw/DNS-Tunnel-Datasets-main/` | ตาม README: PCAP แยกโฟลเดอร์ `normal/` (ปกติจากโดเมน top 1M ของ Cloudflare, ~2,012,494 records), `tunnel/` (เครื่องมือรู้จัก: dnscat2, dnspot, iodine, DNS-shell, tuns, ~962,859 records รวมทั้งชุด; README บอกว่าใช้เทรน), `unkownTunnel/` (tcp-over-dns, CobaltStrike, dns2tcp, ozymandns; ใช้ทดสอบความทนทาน), `crossEndPoint/` (AndIodine บน Android), `wildcard/` (wildcard DNS ปกติ ~639,208 records); ไฟล์ใหญ่ถูกแบ่งเป็นหลายส่วน; ไม่มีไฟล์ LICENSE (README ขอให้อ้างอิง dataset และบทความ GraphTunnel, IEEE 10636232) | **สกัด qname จาก PCAP ด้วยอะไร** (dependency ใหม่ต้องถามก่อน) และนับ query vs response ไม่ให้ซ้ำ; ป้ายมาจากโฟลเดอร์/ไฟล์ ไม่ใช่ต่อแพ็กเก็ต อาจมี query ปกติปนในไฟล์ tunnel; โดเมน tunnel ต่อเครื่องมือมีกี่โดเมน; จำนวน record จริงเทียบ README; ไฟล์ไม่มีนามสกุลในบางโฟลเดอร์คืออะไร; มีเวลาและเครื่องต้นทางพอทำหน้าต่าง (M2) หรือไม่; โฟลเดอร์ไหนเข้า train/val/test และโฟลเดอร์ไหนเก็บไว้ทดสอบความทนทานเท่านั้น; ข้อความเรื่อง license ที่ใช้ในเล่ม |
| CIC-Bell-DNS-EXF-2021 (เสริม X9, เดิมเป็นหลัก) | CSV ต่อแพ็กเก็ต 30 feature (14 stateless, 16 stateful), ป้ายตามเวลาจับ: benign / light / heavy, โจมตีด้วยเครื่องมือตัวเดียวและโดเมนเดียว, ตัวเลขขนาดและจำนวนแถวในหน้าเว็บขัดกันเอง | **มี qname ดิบใน CSV หรือไม่** (ถ้าไม่มี ต้องสกัดจาก PCAP); นับแถวเองและเทียบ; ไฟล์ benign ซ้ำกันหรือไม่ (sha256); ชื่อไฟล์ผิดปกติ (`stateful_features-_light_benign.pcap.csv`); ป้ายตามเวลาจับ ไม่ใช่ตามแพ็กเก็ต อาจมี query ปกติปนในช่วงโจมตี |
| Daumel/dns-exfiltration-dataset (เสริม X9) | CSV 45 คอลัมน์ มี `dns_domain_name`, ปกติ ~798k / โจมตี ~786k, เครื่องมือ 9 ตัว, ไม่ระบุ license | คอลัมน์ `label`, `src_ip`, `timestamp` ใช้ทำหน้าต่างได้หรือไม่; แยกเครื่องมือต่อแถวได้หรือไม่; **license** |
| Mendeley DNS Tunneling Queries (เสริม) | ชื่อโดเมน + ป้าย, 4 เครื่องมือ, CC BY 4.0 | จำนวนแถว/คอลัมน์ (หน้าเว็บไม่บอก) |

**ต้องเสนอเมื่อรายงาน:** (ก) rows/labels ไหนคือ exfil vs benign และที่ต้องตัดออก (ข) **กลุ่มสำหรับแบ่งข้อมูล** (ค) M2 ทำได้หรือไม่ (ง) การจับคู่คอลัมน์ของ dataset กับ feature spec ข้อ 7.2 แถวต่อแถว

> **ข้อควรระวังสำคัญเรื่องกลุ่ม:** แผนล่าสุดแนะนำแบ่งตาม registered domain แต่ถ้า dataset โจมตีใช้**โดเมนเดียว** (เช่น CIC ตามหน้า dataset) การแบ่งตามโดเมนจะทำให้ข้อมูลโจมตีทั้งหมดอยู่ในชุดเดียว เมื่อเป็นเช่นนั้นให้แบ่งตามไฟล์บันทึก/ประเภทไฟล์ที่ส่ง/เซสชัน แล้วรายงานเหตุผล และใช้ leave-one-group-out เป็นการประเมินเสริม (เช่น เทรนด้วยไฟล์ heavy ทดสอบ light)
>
> **สำหรับ GraphTunnel:** tunnel แต่ละเครื่องมือน่าจะใช้โดเมนของตัวเองไม่กี่โดเมน `[ตรวจสอบ]` จึงควรพิจารณาแบ่งตามเครื่องมือ/ไฟล์ PCAP (เช่น leave-one-tool-out) และรายงานว่าโมเดลเจอเครื่องมือที่ไม่เคยเห็นแล้วเป็นอย่างไร `unkownTunnel/`, `crossEndPoint/`, `wildcard/` ห้ามใช้เลือกไฮเปอร์พารามิเตอร์หรือเกณฑ์ ใช้ได้แค่ประเมินหลังตรึงโมเดล

### ขั้น DM-2: loader (`ml/datasets.py`)
ตามแผนล่าสุดขั้น 5 หลังได้รับอนุมัติ: ตาราง `{qname (normalize ตามสัญญา 7.1), registered_domain, label, source_host?, ts_utc?, origin_file}`, dedupe และรายงานจำนวนที่ลบ, Parquet + manifest (sha256 ของไฟล์ต้นทาง, จำนวนแถวต่อคลาส) ข้อมูลดิบ**ไม่ commit เข้า git** (C7)

### ขั้น DM-3: `features/` (ตามแผนล่าสุดขั้น 6 + สเปกสัญญา)
- `lexical.py` ตามสัญญา 7.2 ลำดับและชื่อคงที่; `build.py` ปฏิเสธ input ต้องห้าม; `FEATURE_SPEC_VERSION = "1.0"`
- เทสต์ที่ต้องมี: `contract/fixtures/feature_golden.json` ผ่านทุกกรณี; entropy("aaaa")=0, entropy("abcd")=2.0; digit ratio ของ "a1b2"=0.5; qname เดียวกันจาก event ของ agent และจากแถว dataset ได้ feature เท่ากันทุกตัว; กรณี sub ว่าง
- **ห้ามมีฟังก์ชันที่ใช้ทั้ง dataset ในการคำนวณ feature** (เช่น scale/normalize ทั้งชุดก่อนแบ่ง) การ scale ของ B-LR ต้อง fit บน train เท่านั้นและอยู่ใน pipeline

### ขั้น DM-4: เทรน (ตามแผนล่าสุดขั้น 7)
1. `ml/split.py`: แบ่งตามกลุ่มที่อนุมัติ, seed ตรึง, **assert** ไม่มีกลุ่มหรือ qname ซ้ำข้ามชุด, บันทึก assignment + hash
2. `ml/train.py`: RF กริดเล็กที่จดไว้ (`n_estimators, max_depth, min_samples_leaf, max_features, class_weight`) เลือกด้วย PR-AUC บน grouped CV ของ train; ตรึง `random_state`
3. `ml/baselines.py`: B-rule (entropy+ความยาว), B-LR (scale + LR), B-GBM (xgboost หรือ lightgbm ตาม DECISIONS) ใช้ feature และการแบ่งเดียวกัน
4. เลือก `t_med`, `t_high` จาก validation ตามกฎใน DECISIONS (เช่น FPR ≤ 1% และ precision ≥ 0.95) **รายงานค่าที่ได้ ไม่ปรับให้สวย**
5. บันทึก `models/<model_id>/` ตามสัญญา ข้อ 8 (`model.joblib`, `manifest.json`, `model_card.md`): ข้อมูลเทรน, hash ของการแบ่ง, จำนวนต่อคลาส, ไฮเปอร์พารามิเตอร์, เกณฑ์, ผล validation, feature importance, เวอร์ชันไลบรารี, ข้อจำกัด

**ถ้าผล validation ≈ 1.0 ให้สงสัยการรั่วก่อน** (กลุ่มซ้ำ, feature ที่ผูกกับโดเมน, ป้ายตามเวลาจับ, แถวซ้ำ) ตรวจและรายงานก่อนไปต่อ

### ขั้น DM-5: ประเมิน (`ml/evaluate.py`, ตามแผนล่าสุดขั้น 10 ส่วน dataset)
- รันบน test ของ dataset **ครั้งเดียว** หลังตรึงโมเดลและเกณฑ์; ปฏิเสธการรันถ้า hash ไม่ตรง model card; บันทึกใน manifest ว่า test ถูกใช้แล้ว
- ตัวชี้วัด: precision, recall, F1, PR-AUC, ROC-AUC, confusion matrix, จำนวนต่อคลาส, ขนาดไฟล์โมเดล, เวลาทำนายต่อ query
- **Precision ที่สัดส่วนจริง:** dataset มักมีโจมตีเป็นสัดส่วนสูง (README ของ GraphTunnel ระบุ normal ~2.0M : tunnel ~0.96M หรือประมาณ 68:32 ซึ่งยังไม่ได้นับเอง) ซึ่งไม่เหมือนเครือข่ายจริง ให้รายงาน precision ที่สัดส่วนโจมตี π ที่สมมติ (เช่น 1:100 และ 1:10,000) ด้วย `precision = TPR·π / (TPR·π + FPR·(1−π))` พร้อมบอกว่าเป็นการคำนวณสมมติ ไม่ใช่การวัด
- X2 (ablation กลุ่ม feature): เทรนใหม่บน train/validation เท่านั้น
- X9 (เสริม): เทรนบน dataset หนึ่ง ทดสอบบนอีก dataset (เช่น GraphTunnel → CIC หรือ Daumel และกลับกัน; ต้องดาวน์โหลดชุดที่สองมาเพิ่ม) รายงานตรงๆ ว่าตกลงเท่าไร ถ้า license ไม่ชัด ให้ใช้เฉพาะวิเคราะห์ ไม่แจกจ่ายต่อ

### ขั้น DM-6: ส่งมอบให้ server (ผ่านผู้ประสานงาน)
- โฟลเดอร์ `models/<model_id>/` + `sha256` ที่ต้องใส่ใน `configs/detection.yaml` (มนุษย์ commit)
- allowlist ออฟไลน์ `configs/allowlist.txt` พร้อมแหล่งที่มา วันที่ และเงื่อนไขการใช้ (ใน `docs/decisions.md`)
- ถ้าเทรนบนเครื่องโฮสต์ ต้องใช้ scikit-learn เวอร์ชันเดียวกับ Kali (D8)

## 4. ข้อกำหนดความปลอดภัยของบทบาทนี้

| รหัส | ข้อกำหนด |
|---|---|
| M1 | manifest + sha256 ของโมเดลเป็นสิ่งที่ server ตรวจก่อนโหลด; สร้างทุกครั้งที่บันทึกโมเดล |
| M3 | ไม่มีสคริปต์เทรนที่ดึง event จริงจากฐานข้อมูล server หรือป้ายของผู้วิเคราะห์เข้ามาเทรนโดยอัตโนมัติ |
| M4 | manifest บันทึกที่มาข้อมูลเทรน (ชื่อ dataset, เวอร์ชัน/วันที่, sha256, license) |
| M5 | เทสต์ golden ของ feature ผ่านทั้งใน `ml/` และ `detection/` |
| M7 | ข้อมูลดิบและ Parquet อยู่ใน `data/` ที่ gitignore; ไม่ commit dataset |
| C7 | model card ไม่ฝังข้อมูลดิบ |

## 5. เกณฑ์ผ่าน (ก่อนส่งงาน)

- [ ] รายงาน dataset ที่คุณเปิดไฟล์ตรวจเทียบเองแล้วตรงกัน
- [ ] feature_golden ผ่านทุกกรณี; feature ของ qname เดียวกันจาก agent กับ dataset เท่ากัน
- [ ] เทสต์ไม่รั่วข้ามชุดผ่าน และมีการตรวจด้วยตาอย่างน้อยหนึ่งครั้ง
- [ ] ไม่มี feature ต้องห้ามในโมเดล (ตรวจ `feature_names` ใน manifest)
- [ ] เลือกไฮเปอร์พารามิเตอร์และเกณฑ์จาก validation เท่านั้น; test ใช้ครั้งเดียว (มีหลักฐานใน manifest)
- [ ] RF เทียบ baseline ทุกตัวบนข้อมูลชุดเดียวกัน
- [ ] ผลที่ดีเกินจริงถูกสงสัยและวิเคราะห์สาเหตุแล้ว
- [ ] ทั้งสองคนอธิบายได้ว่า Random Forest ตัดสินอย่างไรและทำไม feature สำคัญๆ จึงสำคัญ

## 6. Prompt สำหรับผู้ช่วยย่อยบทบาทนี้

```text
ROLE: data_model.

Read in this order: CLAUDE.md (Master Prompt + ADDENDUM v3), docs/01_contract.md (sections 0, 7, 8, 11), docs/plan_latest.md (sections 7, 9.1, 10, 11 and the STEP 5, 6, 7, 10 prompts), then docs/02_data_and_model.md.

You may edit ONLY: features/, ml/, models/, eval/metrics.py. Contract or common/ changes go through docs/contract_change_requests/.

Work in the stages DM-1 ... DM-6 of docs/02_data_and_model.md, ONE stage per run. After each stage give the mandatory final report and STOP. Do not start the next stage without my instruction.

Stage DM-1 deliverable is a REPORT ONLY (no loader code): inspect the real dataset files of the MAIN dataset, GraphTunnel / DNS-Tunnel-Datasets, at data/raw/DNS-Tunnel-Datasets-main/ (PCAP files in normal/, tunnel/, unkownTunnel/, crossEndPoint/, wildcard/). It is PCAP only: propose how to extract query names (which library or tool, and ask before adding any dependency), and count queries vs responses so nothing is double-counted. Labels come from folders/files, not per packet: check whether tunnel captures contain benign queries. Propose which folders go into train/validation/test and which are held out for robustness evaluation only (the README says tunnel/ is for training and unkownTunnel/, crossEndPoint/, wildcard/ for robustness; verify, do not assume). There is no LICENSE file: report exactly what the README says about use and citation. Do not rely on the dataset descriptions in this document; they come from web pages and are unverified. Report exactly what the files contain. Then propose the label mapping, the grouping key for splits (warning: if all attacks share one registered domain, splitting by registered domain puts every attack in one split; propose capture-file/session grouping instead), whether window features are feasible, and a row-by-row mapping from dataset columns to the 16 features in contract section 7.2 (or state that a feature cannot be reproduced).

Hard rules for this role: features come ONLY from features/ and ONLY those listed in contract 7.2; forbidden model inputs: qtype, response size, TTL, packet sizes, IPs, any process field, agent_id, the registered domain itself; fit scalers and any statistic on train only; dedupe before splitting; assert no group or qname crosses splits; choose hyperparameters and thresholds on validation only; use the dataset test split exactly once after freezing; never use lab data for training; never report numbers you did not compute by running the code; save a manifest (versions, seeds, input sha256, model sha256) for every training run; raw data never goes into git. If validation metrics are near 1.0, investigate leakage before reporting success and say what you found.

Final report format: Built / How to run / Tests actually run with output / Assumptions / Not verified / Contract change requests / What the humans must check themselves.
```
