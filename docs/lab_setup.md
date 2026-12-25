# คู่มือตั้ง Lab: VMware Workstation + Kali VM (server และ DNS) + Windows VM (เหยื่อและ agent)

> คู่มือประกอบ `dns_exfil_agent_plan_and_ai_prompts.md` ฉบับ ML (ข้อ 8 และ prompt ขั้น 2–3) เขียนจากความรู้ทั่วไปและภาพหน้าจอ VMware ของคุณ **ยังไม่ได้ทดลองทำตามจริง** ชื่อเมนู ชื่ออะแดปเตอร์ และคำสั่งที่ติดเครื่องหมาย `[ตรวจสอบ]` ต้องลองและปรับตามเครื่องของคุณ
>
> **สมมติฐาน:** ใช้ VMware Workstation (ภาพของคุณแสดงเวอร์ชันความเข้ากันได้ 17.5), โฮสต์เป็น Windows (i5-12400F, RAM 32 GB), มี Kali VM อยู่แล้ว (RAM 8 GB, 3 CPU, ดิสก์ 50 GB, เครือข่ายแบบ Bridged) และ **ยังไม่มี Windows VM**
>
> **เครื่องหมาย:** `[ตรวจสอบ]` = ลองยืนยันบนเครื่องก่อนเชื่อ / `[เลือก]` = ทีมเลือกเอง

---

## 1. ภาพรวมและหลักการ

```
 โฮสต์ Windows (เครื่องจริง ต่ออินเทอร์เน็ตได้)
 ├── Windows VM  ── เหยื่อ + agent + Sysmon + ตัวสร้างทราฟฟิก
 └── Kali VM     ── DNS resolver/authoritative + detection server
          ↑ ทั้งสองเชื่อมกันผ่านเครือข่าย Host-only (VMnet1) ไม่มีทางออกอินเทอร์เน็ต
```

**หลักการสำคัญ 5 ข้อ**
1. **ช่วงติดตั้ง (setup):** VM ใช้ NAT เพื่อดาวน์โหลดทุกอย่างให้ครบ
2. **ช่วงทดลอง (experiment):** VM ใช้ **Host-only เท่านั้น** ไม่มีทางออกอินเทอร์เน็ต
3. **ไม่ใช้ Bridged** กับ VM ที่รันทดลอง (Bridged ทำให้ VM อยู่วง LAN เดียวกับเราเตอร์และอุปกรณ์อื่นในบ้าน)
4. **ถ่าย snapshot** ทุกจุดสำคัญ และส่งผลลัพธ์ออกก่อนย้อน snapshot (ย้อนแล้วข้อมูลที่ไม่ได้ส่งออกจะหาย)
5. **ตรวจ isolation ทุกครั้ง** ก่อนสร้างทราฟฟิกโจมตี (ข้อ 8)

---

## 2. แผน IP และทรัพยากร

### 2.1 แผน IP (Host-only)
เปิด VMware → **Edit → Virtual Network Editor** (ต้องใช้สิทธิ์ผู้ดูแล) ดู VMnet1 ว่าได้ subnet อะไร (VMware สุ่มให้ตอนติดตั้ง เช่น `192.168.xx.0/24`) แล้วใช้เลขนั้นในตาราง `[ตรวจสอบ]`

| เครื่อง | ที่อยู่ | บทบาท |
|---|---|---|
| โฮสต์ (VMnet1) | `<NET>.1` | ที่อยู่ของโฮสต์บนเครือข่ายนี้ (ไม่ต้องใช้ในการทดลอง) |
| **Kali VM** | `<NET>.10` | DNS resolver, authoritative, detection server |
| **Windows VM** | `<NET>.20` | เหยื่อ + agent |

- ใช้ **IP คงที่ (static)** ทั้งสองเครื่องตอนทดลอง เพื่อให้ตั้ง DNS ชี้ไป Kali ได้แน่นอน
- ใน Virtual Network Editor ของ VMnet1 อาจปิด DHCP ของ VMware เพื่อกัน IP สับสน `[เลือก]`
- **ตรวจว่าไม่ได้เปิดการแชร์อินเทอร์เน็ต (ICS) หรือบริดจ์ VMnet1 บนโฮสต์** เพราะจะทำให้ Host-only ไม่แยกขาดจริง `[ตรวจสอบ]`

### 2.2 ทรัพยากร VM (ประมาณการ ปรับได้)
| VM | CPU | RAM | ดิสก์ | หมายเหตุ |
|---|---|---|---|---|
| Kali (clone) | 3–4 | 6–8 GB | 50 GB + ดิสก์ข้อมูลลูกที่ 2 ขนาด 60 GB `[ถ้า df -h ชี้ว่าที่เหลือน้อย]` | รัน DNS + server + (replay/ประเมินผลได้ถ้าไม่หนัก) |
| Windows | 2–4 | 4–6 GB | 60 GB | Sysmon + agent + เบราว์เซอร์ใช้สร้างทราฟฟิกปกติ |
| รวม | | ≤ ~14 GB | | โฮสต์เหลือ RAM พอใช้งานต่อ (32 GB) |

- ตรวจพื้นที่ว่างของไดรฟ์ที่เก็บไฟล์ VM บนโฮสต์ (VM เดิมอยู่ที่ `C:\Virtual Machines`) ก่อนสร้างเครื่องใหม่และ clone
- ทุก snapshot กินพื้นที่เพิ่ม ลบอันที่ไม่จำเป็นเป็นระยะ

### 2.3 Dataset และเครื่องที่ใช้เทรนโมเดล `[เลือก]`
- **แนะนำให้เทรนบนเครื่องโฮสต์** (RAM 32 GB) ไม่ต้องเอา dataset ขนาดใหญ่เข้า VM และไม่ต้องเพิ่มทรัพยากรให้ Kali ถ้าจะเทรนบน Kali ให้เพิ่ม RAM/ดิสก์ตามขนาด dataset ที่ตรวจได้จริง `[ตรวจสอบขนาดไฟล์หลังดาวน์โหลด]`
- ดาวน์โหลด dataset จากแหล่งทางการ ตรวจเงื่อนไขการใช้งาน และเก็บไว้ในโฟลเดอร์ `data/` ที่ไม่ commit เข้า git
- ทั้งเครื่องที่เทรนและ Kali (ที่รัน server) ต้องใช้ **Python และ scikit-learn เวอร์ชันเดียวกัน** ไม่งั้นไฟล์โมเดล (joblib) อาจโหลดไม่ได้หรือให้ผลต่าง วิธีง่ายที่สุดคือติดตั้งจาก `requirements-server.txt` ไฟล์เดียวกันทั้งสองเครื่อง
- สิ่งที่ส่งเข้า Kali มีแค่ **ไฟล์โมเดล + model card + ค่า hash** (ไฟล์เล็ก) ไม่ต้องส่ง dataset

---

## 3. เตรียม Kali VM

### 3.1 Clone จาก VM เดิม
1. ปิด VM (Power off ไม่ใช่ suspend)
2. คลิกขวา VM → **Manage → Clone → Create a full clone** ตั้งชื่อเช่น `Kali-dnslab`
3. ใช้ตัว clone ทำโปรเจกต์นี้ (VM เดิมไว้ใช้แล็บอื่น เพราะอาจมีเครื่องมือและบริการที่แอบส่งทราฟฟิกปนอยู่ ผมไม่ทราบว่ามีอะไรบ้าง)
4. **ในหน้าคำอธิบาย (Description) ของ VM อย่าเขียนรหัสผ่าน** (ในภาพหน้าจอก่อนหน้ามีรหัสอยู่ ควรเปลี่ยนรหัสและเก็บใน password manager)

### 3.2 ตั้งค่าเครือข่ายของ VMware
VM → **Edit virtual machine settings → Network Adapter**
- ช่วงติดตั้ง: **NAT**
- ช่วงทดลอง: **Custom: Specific virtual network → VMnet1 (Host-only)**

### 3.3 ตรวจพื้นที่และทรัพยากรใน Kali
```bash
df -h /        # พื้นที่ดิสก์ที่เหลือ
free -h        # RAM
nproc          # จำนวน CPU
```
ถ้าพื้นที่น้อย (ต่ำกว่าราว 20 GB) ให้เพิ่มดิสก์เสมือนลูกที่สองแล้ว mount ที่ `/data` (เพิ่มได้จาก VM settings → Add → Hard Disk แล้วสร้าง partition/ฟอร์แมตในลีนุกซ์ ซึ่งผมไม่ลงรายละเอียด ให้ทำตามคู่มือของ Linux `[ตรวจสอบ]`)

### 3.4 ติดตั้งซอฟต์แวร์ (ทำตอน NAT เท่านั้น)
```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip git tcpdump wireshark   # ตัวอย่าง ปรับตามที่ใช้จริง
```
- สร้าง virtual environment ของโปรเจกต์และติดตั้งไลบรารีทั้งหมดจาก `requirements-server.txt` **ตอนนี้** (รวม scikit-learn, joblib, numpy, pandas ที่ server ใช้โหลดโมเดลและทำนาย) เพราะพอเปลี่ยนเป็น Host-only จะ `pip install` ไม่ได้
- ถ้าจะใช้ Docker บน Kali ให้ติดตั้งและดึง image ตอนนี้ด้วย (แผนนี้ไม่บังคับใช้ Docker) `[เลือก]`
- ตรวจเวอร์ชันของทุกอย่างที่ติดตั้งและบันทึกลง `docs/decisions.md`
- **ไม่อัปเดตระบบ (`apt upgrade`) ระหว่างช่วงเก็บข้อมูลจริง** เพราะ Kali เป็น rolling release เวอร์ชันแพ็กเกจอาจเปลี่ยนและทำให้ผลต่างกัน

### 3.5 ตั้ง IP คงที่ฝั่ง Host-only
Kali ใช้ NetworkManager เป็นหลัก ให้ทำโปรไฟล์ 2 ชุดแล้วสลับได้ `[ตรวจสอบ: ชื่อ connection และอินเทอร์เฟซของคุณ]`
```bash
nmcli con show                          # ดูชื่อ connection และชื่ออินเทอร์เฟซ (เช่น eth0)
# โปรไฟล์ช่วงทดลอง (Host-only, static)
sudo nmcli con add type ethernet ifname eth0 con-name lab-hostonly \
  ipv4.method manual ipv4.addresses <NET>.10/24
# ไม่ตั้ง gateway ไม่ตั้ง DNS ภายนอก เพื่อไม่ให้มีเส้นทางออก
# สลับใช้งาน:
sudo nmcli con up lab-hostonly          # ช่วงทดลอง
sudo nmcli con up "<โปรไฟล์ DHCP เดิม>"   # ช่วงติดตั้ง (NAT)
```

### 3.6 บริการ DNS และ server บน Kali
- รัน DNS server ของ lab (ตามขั้น 2 ของชุด prompt) ผูกกับ `<NET>.10` เท่านั้น ไม่ใช้ `0.0.0.0`
- พอร์ต 53 ต้องใช้สิทธิ์สูง และอาจชนกับบริการที่ใช้พอร์ตนี้อยู่ ตรวจด้วย:
  ```bash
  sudo ss -lunp | grep ':53'     # ดูว่ามีอะไรใช้ UDP 53 อยู่ไหม
  ```
- Detection server (เช่นพอร์ต 8000) ผูกกับ `<NET>.10` เท่านั้น

### 3.7 ถ่าย snapshot ของ Kali
| ชื่อ snapshot | ถ่ายเมื่อ |
|---|---|
| `kali-base` | หลัง clone ก่อนติดตั้งอะไร |
| `kali-lab-ready` | ติดตั้งครบ ทดสอบ DNS server และ server เบื้องต้นแล้ว (ยังอยู่ NAT) |
| `kali-pre-exp-<ชื่อ>` | ก่อนการทดลองสำคัญแต่ละครั้ง |

---

## 4. เตรียม Windows VM

### 4.1 หา ISO และสร้าง VM
1. **ลิขสิทธิ์:** ใช้ ISO ที่ได้สิทธิ์ถูกต้อง เช่นรุ่นทดลองจาก Microsoft Evaluation Center หรือสิทธิ์ของมหาวิทยาลัย `[ตรวจสอบเงื่อนไขและอายุการใช้งานกับเว็บ Microsoft และมหาวิทยาลัย]`
2. **เลือกรุ่น:** Windows 11 บน VMware Workstation ต้องใช้ UEFI และ TPM เสมือน ซึ่งตามที่ผมเข้าใจต้องเข้ารหัสไฟล์ VM ด้วย (ตั้งรหัสผ่านเข้ารหัส) ส่วน Windows 10 ตั้งค่าง่ายกว่า แต่ต้องตรวจสถานะการสนับสนุนและเงื่อนไขของรุ่นที่หาได้ `[ตรวจสอบ]`
3. สร้าง VM: **File → New Virtual Machine**, ตั้ง 2–4 CPU, 4–6 GB RAM, ดิสก์ 60 GB (แบบ thin หรือ preallocate ตามที่ต้องการ)
4. ช่วงติดตั้งตั้ง Network Adapter เป็น **NAT**
5. ติดตั้ง Windows แล้วติดตั้ง **VMware Tools** (VM → Install VMware Tools)
6. ตั้งบัญชีผู้ใช้ปกติสำหรับการทดลอง (ไม่ใช้บัญชีที่ใช้งานจริงของคุณ) และตั้งรหัสผ่านที่ไม่ซ้ำกับที่อื่น

### 4.2 ติดตั้งซอฟต์แวร์ (ตอน NAT)
| รายการ | หมายเหตุ |
|---|---|
| Python (ตามเวอร์ชันใน decisions) | ติดตั้งจาก python.org แล้ว `pip install -r requirements-agent.txt` ทันที ตอนยังออนไลน์ |
| Sysmon (Microsoft Sysinternals) | ดาวน์โหลดจากเว็บของ Microsoft และตรวจลายเซ็นไฟล์ก่อนใช้ (เช่น PowerShell `Get-AuthenticodeSignature`) `[ตรวจสอบ]` |
| เบราว์เซอร์ และแอปที่ใช้สร้างทราฟฟิกปกติ (git, pip ฯลฯ) | ฉาก B1–B3 |
| ตัวช่วยอ่านไฟล์/โค้ดของโปรเจกต์ | ส่งโค้ดเข้ามาแบบอ่านอย่างเดียว (ดูข้อ 4.5) |

- **อย่าปิด Windows Defender** เพื่อให้ทดลองได้ง่ายขึ้น ถ้ามันขวางตัวสร้างทราฟฟิกให้ปรึกษาอาจารย์ แทนการหาทางหลบ (ตามกฎใน Master Prompt)

### 4.3 ติดตั้ง Sysmon และตรวจ Event ID 22 `[ตรวจสอบทุกขั้น]`
1. เปิด PowerShell **แบบผู้ดูแลระบบ**
2. ดู schema ของเวอร์ชันที่ติดตั้งเพื่อเขียนไฟล์ตั้งค่าให้ตรง: `Sysmon64.exe -s`
3. สร้างไฟล์ตั้งค่า (ตัวอย่างโครง ต้องปรับ `schemaversion` ให้ตรงเวอร์ชันและตรวจว่าเปิดเหตุการณ์ DNS ถูกต้อง):
   ```xml
   <Sysmon schemaversion="<ตามผล -s>">
     <EventFiltering>
       <DnsQuery onmatch="exclude" />
     </EventFiltering>
   </Sysmon>
   ```
4. ติดตั้ง: `Sysmon64.exe -accepteula -i sysmon-config.xml`
5. สร้างเหตุการณ์ DNS (เช่น `nslookup example.test`) แล้วดูเหตุการณ์:
   ```powershell
   Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=22} -MaxEvents 5 |
     Format-List TimeCreated, Message
   ```
6. **ส่งตัวอย่าง event (XML) 3–5 รายการ** ให้ AI ตามขั้น 3 ของชุด prompt: `Get-WinEvent ... | ForEach-Object { $_.ToXml() }`
7. ตรวจ: มีฟิลด์ชื่อที่ถูกถาม, พาธและ PID/GUID ของโปรเซสหรือไม่ และมีชนิด record กับขนาดคำตอบหรือไม่ (ผมจำได้ว่าน่าจะไม่มี)
8. **ถ้า Sysmon ไม่ได้ผล** ให้ทดลองทางสำรอง (เหตุการณ์ DNS Client ของ Windows/ETW) `[ตรวจสอบ]` แล้วอัปเดต `docs/decisions.md`

### 4.4 ตั้ง IP และ DNS ช่วงทดลอง
เมื่อเปลี่ยนเป็น Host-only แล้ว ตั้งค่าในตัว Windows (ชื่ออะแดปเตอร์มักเป็น `Ethernet0` บน VMware แต่ต้องดูจริง `[ตรวจสอบ]`):
```powershell
Get-NetAdapter                                   # ดูชื่ออะแดปเตอร์
New-NetIPAddress -InterfaceAlias "Ethernet0" -IPAddress <NET>.20 -PrefixLength 24
Set-DnsClientServerAddress -InterfaceAlias "Ethernet0" -ServerAddresses <NET>.10
# ไม่ตั้ง default gateway
```
กลับไปช่วงติดตั้ง (NAT) ต้องคืนค่าเป็นอัตโนมัติ (DHCP) ก่อน: `Set-NetIPInterface -InterfaceAlias "Ethernet0" -Dhcp Enabled` และ `Set-DnsClientServerAddress -InterfaceAlias "Ethernet0" -ResetServerAddresses` (ถ้าเคยตั้ง IP คงที่ไว้ อาจต้องลบที่อยู่เดิมด้วย `Remove-NetIPAddress`)

### 4.5 ส่งโค้ดและเก็บผลลัพธ์ (ระวังเรื่อง isolation)
- **ส่งโค้ดเข้า VM:** ใช้ git ตอน NAT หรือโฟลเดอร์แชร์ของ VMware แบบ **อ่านอย่างเดียว**
- **โฟลเดอร์แชร์ลดความแยกขาด** เพราะให้ VM เข้าถึงไฟล์บนโฮสต์ได้ ควรเปิดเฉพาะโฟลเดอร์เดียว แบบอ่านอย่างเดียว และปิดเมื่อเริ่มทดลอง
- **เก็บผลออก:** ส่งเฉพาะผลที่ประมวลแล้ว (ตาราง JSON/CSV) ไม่ส่ง PCAP หรือข้อมูลดิบที่มีข้อมูลส่วนบุคคลออกจาก VM ตามที่ไม่จำเป็น และไม่ commit เข้า git
- **ห้ามเก็บโทเค็น/คีย์ในโฟลเดอร์ที่แชร์หรือในโค้ด**
- **ส่งไฟล์โมเดลเข้า Kali:** คัดลอกไฟล์โมเดล + model card ตอน NAT (ผ่าน git ถ้าตกลงให้ commit ไฟล์โมเดล) หรือผ่านโฟลเดอร์แชร์แบบอ่านอย่างเดียวแล้วปิด แล้วตรวจ hash บน Kali ด้วย `sha256sum <ไฟล์โมเดล>` ให้ตรงกับ model card

### 4.6 snapshot ของ Windows
| ชื่อ snapshot | ถ่ายเมื่อ |
|---|---|
| `win-base` | ติดตั้ง Windows + VMware Tools เสร็จ |
| `win-sysmon-ready` | ติดตั้ง Python, Sysmon, แอปทั้งหมด และยืนยัน Event ID 22 แล้ว (ยังอยู่ NAT) |
| `win-pre-exp-<ชื่อ>` | ก่อนการทดลองสำคัญ (หลังสลับเป็น Host-only และผ่านการตรวจ isolation) |

---

## 5. สลับโหมดเครือข่าย

| ขั้น | Kali | Windows |
|---|---|---|
| **เข้าช่วงทดลอง** | ปิด VM → ตั้ง Network Adapter เป็น VMnet1 → เปิด → `nmcli con up lab-hostonly` | ปิด VM → ตั้ง Network Adapter เป็น VMnet1 → เปิด → ตั้ง IP/DNS ตามข้อ 4.4 |
| **กลับช่วงติดตั้ง** | ตั้ง Adapter เป็น NAT → `nmcli con up "<โปรไฟล์ DHCP>"` | ตั้ง Adapter เป็น NAT → คืนค่า DHCP |

- เปลี่ยนโหมดตอน VM ปิดอยู่จะชัวร์กว่า
- **ถ้าลืมเปลี่ยนกลับก่อนลงซอฟต์แวร์ใหม่** ติดตั้งไม่ได้ ซึ่งปลอดภัยกว่าการลืมเปลี่ยนไปช่วงทดลอง

---

## 6. ซิงค์เวลา

ระบบใช้เวลาใน event ทุกอย่าง (UTC) เวลาเพี้ยนระหว่าง VM ทำให้ replay และการจับคู่เซสชันผิด
- เปิด VMware Tools time sync หรือใช้วิธีที่เหมาะกับแต่ละ OS `[ตรวจสอบตัวเลือกใน VM settings → Options → VMware Tools]`
- ตรวจก่อนรันทุกครั้ง: Kali `date -u` เทียบกับ Windows PowerShell `(Get-Date).ToUniversalTime()` ความต่างควรไม่กี่วินาที (กำหนดเกณฑ์ที่ยอมรับได้เองและบันทึก)
- ให้ server เก็บทั้งเวลาใน event และเวลาที่ server ได้รับ เพื่อตรวจความเพี้ยนของนาฬิกาย้อนหลังได้ `[เลือก: เพิ่มในขั้น 4 ของชุด prompt]`

---

## 7. ปัญหาที่พบบ่อยและวิธีตรวจ

| อาการ | สาเหตุที่เป็นไปได้ | วิธีตรวจ/แก้ |
|---|---|---|
| Windows ping Kali ไม่ได้ | ไฟร์วอลล์ Windows บล็อก ICMP, IP ไม่อยู่ subnet เดียวกัน, Adapter ไม่ใช่ VMnet1 | ตรวจ IP ทั้งสองฝั่ง, ลอง `nslookup` ตรงไป `<NET>.10` แทน ping |
| nslookup ไม่ตอบ | DNS server ไม่ได้รัน/ผูกผิด IP/พอร์ต 53 ชน | `sudo ss -lunp | grep ':53'` บน Kali, ดู log ของ DNS server |
| ไม่เห็น Event ID 22 | Sysmon ไม่ได้ติดตั้ง/ตั้งค่า, อ่านผิดช่อง, ไฟล์ตั้งค่าไม่ตรง schema | `Sysmon64.exe -s`, ตรวจชื่อช่องบันทึก, ลองอ่านด้วย Event Viewer ก่อน |
| มี event น้อยกว่าที่ query จริง | DNS cache ของ Windows หรือ Sysmon กรองบางอย่าง | ทดลองถามชื่อเดิมซ้ำและชื่อใหม่ เทียบกับ log ของ DNS server `[ตรวจสอบ]` |
| `pip install` ไม่ได้ | อยู่ช่วง Host-only | สลับกลับ NAT |
| Windows Update/แอปบ่นว่าไม่มีเน็ต | Host-only ไม่มีทางออก | ปกติ ไม่ต้องแก้ (เป็นส่วนหนึ่งของทราฟฟิกพื้นหลัง B6) |
| VM ช้า | ทรัพยากรไม่พอหรือ snapshot ซ้อนกันมาก | เพิ่ม RAM/CPU ตามข้อ 2.2, ลบ snapshot เก่า |
| ต่อเน็ตไม่ได้ตอนติดตั้ง | Adapter ยังเป็น Host-only หรือมีค่า IP คงที่ค้าง | สลับกลับ NAT และคืนค่า DHCP |

---

## 8. ตรวจ isolation (ทำทุกครั้งก่อนรันฉากโจมตี)

> มีสคริปต์ตรวจให้แล้วทั้งสองเครื่อง: `lab/check_isolation.py` (Kali) และ `lab/check_isolation.ps1` (Windows) วิธีใช้อยู่ใน `lab/README.md` คำสั่งด้านล่างไว้ตรวจเองด้วยมือ

**Kali (ช่วง Host-only)**
```bash
ip addr                         # ต้องมีเฉพาะที่อยู่ <NET>.10 บน lab (ไม่มี NAT)
ip route                        # ต้องไม่มี default route
ping -c 1 -W 2 8.8.8.8          # ต้อง "ไม่ผ่าน"
sudo ss -lntup                  # บริการ DNS/server ต้องผูกกับ <NET>.10 เท่านั้น ไม่ใช่ 0.0.0.0
```
**Windows (ช่วง Host-only)**
```powershell
ping 8.8.8.8                    # ต้อง "ไม่ผ่าน"
Get-NetIPConfiguration          # ต้องไม่มี default gateway
nslookup example.test <NET>.10  # ต้องตอบตามที่ตั้งไว้ใน resolver
```
**ตรวจเพิ่ม:** ใน VM settings ทั้งสองเครื่อง Network Adapter ต้องเป็น VMnet1 (ไม่ใช่ Bridged/NAT), ไม่มีโฟลเดอร์แชร์ที่เปิดอยู่โดยไม่จำเป็น และ resolver ของ lab ไม่มี forwarder ไปภายนอก

ถ้ามีข้อใดไม่ผ่าน **ห้ามรันฉากโจมตี** ผล PASS/FAIL ควรบันทึกไว้ในโฟลเดอร์ผลการทดลองด้วย (ขั้น 2 ของชุด prompt มีสคริปต์สำหรับฝั่ง Kali)

---

## 9. Checklist ก่อนรันการทดลองทุกครั้ง

- [ ] อะแดปเตอร์ของทั้งสอง VM เป็น Host-only (VMnet1) และ IP ตรงกับแผน
- [ ] ผล isolation ตามข้อ 8 ผ่านทุกข้อ
- [ ] เวลาของ Kali และ Windows ต่างกันไม่เกินเกณฑ์
- [ ] DNS server และ detection server รันอยู่ ผูกกับ `<NET>.10`
- [ ] agent ชี้ไป server และใช้โทเค็น/คีย์ที่ถูกต้องและไม่ได้อยู่ในโค้ดหรือโฟลเดอร์แชร์
- [ ] snapshot `pre-exp-<ชื่อ>` ถ่ายแล้วทั้งสองเครื่อง
- [ ] ปิดโฟลเดอร์แชร์ที่ไม่จำเป็น
- [ ] ไฟล์โมเดลและไฟล์ config ของ detection (เกณฑ์, allowlist) ถูกตรึง (ถ้ารันชุด test) และ hash ตรงกับ model card/manifest
- [ ] server โหลดโมเดลสำเร็จและรายงานเวอร์ชันโมเดลที่ถูกต้อง
- [ ] เวอร์ชันของ Kali, Windows, VMware, Python, Sysmon, scikit-learn และไลบรารีอื่นถูกบันทึกใน `docs/decisions.md`
- [ ] รู้แล้วว่าจะเก็บผลลัพธ์ออกจาก VM อย่างไร ก่อนจะย้อน snapshot

## 10. หลังจบการทดลอง

1. ส่งผลลัพธ์ที่ประมวลแล้วออกจาก VM (ไม่ส่งข้อมูลดิบที่มีข้อมูลส่วนบุคคล)
2. ตรวจ manifest ว่าบันทึกเวอร์ชันและ hash ครบ
3. ถ่าย snapshot หรือ export VM ถ้าต้องการเก็บสถานะที่ทำซ้ำได้
4. ย้อนกลับเป็น snapshot สะอาดเมื่อต้องเริ่มรอบใหม่
5. ลบข้อมูลที่ไม่จำเป็นต้องเก็บ (ตามนโยบายอายุเก็บข้อมูลของโครงงาน)

## 11. ลำดับการเตรียมในสัปดาห์ 1–3 (สอดคล้องกับแผน)

1. สัปดาห์ 1: clone Kali, ตั้ง Virtual Network Editor/แผน IP, ติดตั้งซอฟต์แวร์ฝั่ง Kali ตอน NAT, ถ่าย `kali-lab-ready`; ดาวน์โหลด dataset ลงเครื่องที่ใช้เทรน (ข้อ 2.3) แล้วเปิดดูโครงสร้าง
2. สัปดาห์ 1–2: หา ISO สร้าง Windows VM, ติดตั้ง VMware Tools/Python/Sysmon, ยืนยัน Event ID 22, ถ่าย `win-sysmon-ready`
3. สัปดาห์ 2–3: สลับเป็น Host-only ตั้ง IP/DNS, รันตรวจ isolation, ทดสอบ nslookup จาก Windows ไป Kali และให้เห็นใน log ของ DNS server และใน Sysmon พร้อมกัน
4. สัปดาห์ 3: เก็บตัวอย่าง event จริงให้ทีม และเริ่มขั้น 3 ของชุด prompt

## 12. สิ่งที่ผมยังไม่ทราบและต้องตรวจ

- subnet จริงของ VMnet1 บนเครื่องคุณ และชื่ออินเทอร์เฟซ/โปรไฟล์เครือข่ายใน Kali กับ Windows
- รุ่น Windows ที่หาได้ ลิขสิทธิ์ และเงื่อนไขของ VMware สำหรับรุ่นนั้น
- ว่า Sysmon เวอร์ชันที่ดาวน์โหลดมีฟิลด์อะไรใน Event ID 22 และไฟล์ตั้งค่าต้องมีโครงอย่างไร
- ว่าบริการใดบน Kali ใช้พอร์ต 53 อยู่แล้ว
- ผลของ DNS cache ต่อจำนวน event ที่ Sysmon บันทึก
- ขนาดและโครงสร้างจริงของ dataset (มีชื่อโดเมนดิบหรือไม่) และทรัพยากรที่ต้องใช้เทรน
- รูปแบบชื่อโดเมนจาก Sysmon (ตัวพิมพ์, จุดท้าย) ว่าตรงกับที่ feature extractor คาดไว้หรือไม่
