import base64

# 1. ใช้ข้อความจำลองเท่านั้น ตามขอบเขตของโครงงาน
dummy_text = b"NZ2WK3THN5XGKOA="

# 2. เข้ารหัสเป็น Base32
encoded = base64.b32encode(dummy_text).decode("ascii")

print(f"ต้นฉบับ ({len(dummy_text)} bytes): {dummy_text}")
print(f"หลังเข้ารหัส ({len(encoded)} chars): {encoded}")
print(f"ความยาวเพิ่มขึ้น: {len(encoded) / len(dummy_text):.2f} เท่า")