# ระบบตรวจจับการลักลอบส่งข้อมูลผ่าน DNS

โครงงานนี้ตรวจจับการซ่อนข้อมูลไว้ในชื่อ DNS (DNS tunnelling / exfiltration) โดยติดตั้ง agent บน Windows
แล้วใช้ Random Forest บน server ตัดสินจากลักษณะของชื่อที่ถูกถาม

> งานวิจัยเพื่อการป้องกัน ทดลองเฉพาะใน lab ที่แยกจากอินเทอร์เน็ต ใช้ข้อมูลปลอมและโดเมน `.test` เท่านั้น

## ระบบทำงานอย่างไร

```mermaid
flowchart LR
  A[โปรแกรมบน Windows<br>ถามชื่อ DNS] --> B[Sysmon<br>Event ID 22]
  B --> C[Agent<br>เก็บและส่ง]
  C --> D[Server<br>ตรวจจับ]
  D --> E[Dashboard<br>แสดงแจ้งเตือน]
```

server ตรวจสองแบบ

- **M1 ดูทีละชื่อ:** Random Forest ใช้ 16 feature ของ subdomain เช่น ความยาว ความสุ่ม และชนิดอักขระ
- **M2 ดูหลายชื่อรวมกัน:** กฎนับปริมาณอักขระต่อโดเมนในช่วง 10 นาที และ 1 ชั่วโมง

ข้อมูลโปรแกรมต้นทางใช้แสดงที่มาเท่านั้น ไม่ใช้ตัดสิน

## สถานะ (25 ธันวาคม 2026)

| ส่วนของงาน | สถานะ |
|---|---|
| ชุดข้อมูล, feature, การเทรน และการประเมินบนชุดข้อมูล | เสร็จ |
| agent บน Windows, server และ dashboard | ส่วนหลักเสร็จ ทดสอบใน lab แล้ว |
| กฎ M2 | ทำงานแล้ว ยังไม่ได้ปรับเกณฑ์ |
| การทดลองวัดผลใน lab | วางแผนแล้ว ลองระบบไป 3 ครั้ง **ยังไม่มีผลวัด** |

## ผลบนชุดข้อมูล

ใช้ชุดทดสอบเพียงครั้งเดียว และเครื่องมือโจมตีทั้งสี่เป็นเครื่องมือที่โมเดลไม่เคยเห็นตอนเทรน

| สิ่งที่วัด (ระดับ MEDIUM) | ผล |
|---|---|
| เตือนผิดบนชื่อปกติทั่วไป | 0.53% (20 จาก 3,785) |
| จับ cobaltstrike | 98.3% |
| จับ dns2tcp (มีเพียง 296 แถว) | 98.6% |
| จับ tcp-over-dns | **20.9%** |
| จับ ozymandns | **1.9%** |
| เตือนผิดบนบริการปกติที่ชื่อเหมือนสุ่ม เช่น CDN | **50.4%** |

**ข้อจำกัดหลัก**

- โมเดลพึ่งความยาวของชื่อ จึงจับเครื่องมือที่ใช้ชื่อสั้นได้น้อย
- บริการปกติที่ใช้ชื่อเหมือนสุ่มถูกเตือนผิดบ่อย
- โปรแกรมที่ส่ง DNS เองโดยไม่ผ่าน Windows เช่น `nslookup` จะมองไม่เห็น

รายละเอียดอยู่ใน [known_limitations.md](docs/known_limitations.md)

## ควรอ่านอะไรก่อน

| เอกสาร | เนื้อหา |
|---|---|
| [รายงานความคืบหน้า](docs/progress_2026-12-23.md) | ภาพรวมของงานและผลที่ได้ |
| [หลักฐานและวิธีที่เปลี่ยนไป](docs/thesis_evidence.md) | ผลทดลองทุกครั้ง รวมถึงผลที่ไม่ดี |
| [แผนการทดลองใน lab](docs/experiment_plan.md) | วิธีวัดผลที่กำหนดไว้ล่วงหน้า |
| [รายงานการประเมินโมเดล](docs/reports/DM-5_evaluation_report.md) | ตัวเลขฉบับเต็ม (อังกฤษ) |
| [สถานะทางเทคนิค](docs/STATUS.md) | รายละเอียดทุกส่วนและวิธีสร้างซ้ำ (อังกฤษ) |

## โฟลเดอร์สำคัญ

| โฟลเดอร์ | หน้าที่ |
|---|---|
| `agent/` | โปรแกรมบน Windows |
| `server/`, `detection/` | รับข้อมูล ตรวจจับ ล็อกอิน และ API |
| `dashboard/` | หน้าเว็บ |
| `features/`, `ml/`, `models/` | 16 feature, การเทรน และโมเดล |
| `sim/`, `lab/` | ตัวส่งข้อมูลจำลองและเครื่องมือตรวจ lab |
| `contract/` | รูปแบบข้อมูลที่แต่ละส่วนใช้ร่วมกัน |
| `eval/`, `tests/` | การวัดผลและการทดสอบอัตโนมัติ |

## ลองรัน

ใช้ Python 3.13 บน Windows

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements-server.txt -r requirements-test.txt
```

ดูหน้า dashboard ด้วยข้อมูลสมมติ แล้วเปิด <http://127.0.0.1:8100>
ล็อกอินด้วยชื่อ `alice` และรหัสผ่านอะไรก็ได้ ยกเว้น `wrong`

```powershell
.venv\Scripts\python dashboard/mock/server.py
```

รันการทดสอบของแต่ละส่วน ส่วนการทดสอบทั้งระบบดูคำสั่งใน [STATUS.md](docs/STATUS.md)

```powershell
.venv\Scripts\python -m unittest discover -s tests -p "test_*.py"
```

การติดตั้งใน lab อยู่ใน [lab/README.md](lab/README.md)

## ชุดข้อมูล

ชุดข้อมูลไม่ได้อยู่ใน repository นี้

- **GraphTunnel / DNS-Tunnel-Datasets:** [ต้นทาง](https://github.com/ggyggy666/DNS-Tunnel-Datasets)
  จากบทความ [GraphTunnel: Robust DNS Tunnel Detection Based on DNS Recursive Resolution Graph](https://ieeexplore.ieee.org/document/10636232)
- **ข้อมูลการใช้งานปกติ:** เก็บเองจาก Windows VM ใน lab

การพัฒนาโครงงานนี้ใช้ Claude Code ช่วยเขียนโค้ดและเอกสาร
