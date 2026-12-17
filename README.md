# Cisco-Web-application-Network-Automation

> **Learning Project / โปรเจกต์ตอนเรียน**
>
> **EN:** This repository is a **student project created during my studies** to practice and learn the fundamentals of **network automation** using Python, Flask, and Netmiko with Cisco IOS devices. It is preserved here as a learning archive and reference, and is **not intended for production environments** without proper security hardening.
>
> **TH:** โปรเจกต์นี้เป็น **โปรเจกต์ตอนเรียน** ที่พัฒนาขึ้นเพื่อฝึกปฏิบัติและเรียนรู้พื้นฐานด้าน **Network Automation** (การจัดการอุปกรณ์เครือข่าย Cisco ผ่านเว็บแอปพลิเคชันด้วย Python, Flask และ Netmiko) โดยเก็บไว้เป็นผลงานอ้างอิงจากการเรียนรู้พื้นฐาน และ **ยังไม่เหมาะสำหรับใช้งานจริงในระบบ Production** หากยังไม่ได้ปรับปรุงด้านความปลอดภัยเพิ่มเติม

---

## Overview / ภาพรวมโปรเจกต์

A web-based network automation tool for managing Cisco IOS devices (Routers, Layer 2 Switches, and Layer 3 Switches) via SSH using Netmiko.

เว็บแอปพลิเคชันสำหรับทดลองและเรียนรู้การทำ Network Automation บนอุปกรณ์ Cisco (Router, Switch Layer 2 และ Switch Layer 3) ผ่าน SSH ด้วย Netmiko

### Key Features / ฟีเจอร์หลักที่ทดลองพัฒนา

- **Device Management:** Add, edit, and delete Cisco devices (Router, Switch L2, Switch L3) stored in a unified SQLite database (`network_automation.db`) with encrypted credentials
- **Interface Configuration:** Configure IP addresses and interface settings for Routers, Switch L2, and Switch L3
- **VLAN Management:** Create, edit, and delete VLANs on Layer 2 and Layer 3 switches
- **DHCP Configuration:** Manage DHCP pools and excluded addresses on Routers and Switch L3
- **ACL Management:** Configure, edit, delete, and apply Access Control Lists on Routers and Switch L3
- **NAT & Static Routing:** Configure basic NAT rules and static routes on Routers and Switch L3
- **Backup & Import:** Export/backup and import device running configurations
- **Auth, CSRF & Logging:** Session login, CSRF protection, and ISO-8601 activity log tracking (`network_automation.db`)

---

## Requirements

- Python 3.7+
- Flask
- Netmiko
- Paramiko
- Cryptography (Fernet encryption for stored device credentials)
- Werkzeug
- SQLite3 (included with Python)

### Optional Environment Variables

- `FLASK_SECRET_KEY`: Secret key for Flask session signing (auto-generated into `.instance_secret` if omitted)
- `DEVICE_ENCRYPTION_KEY`: Base64 Fernet key for encrypting stored device credentials (auto-generated into `.device_key` if omitted)
- `PORT`: HTTP port (defaults to `8080`)

---

## Installation & Setup (Lab / Learning Environment)

1. Clone this repository:
   ```bash
   git clone https://github.com/NineMeen/Cisco-Web-application-Network-Automation.git
   ```

2. Create a virtual environment (optional but recommended):
   ```bash
   cd Cisco-Web-application-Network-Automation
   python -m venv venv
   source venv/bin/activate  # On Windows use `venv\Scripts\activate`
   ```

3. Install the required packages:
   ```bash
   pip install -r requirements.txt
   ```

4. Set up the SQLite databases:
   ```bash
   python setupdb.py
   ```

5. Run the application:
   ```bash
   python app.py
   ```

6. Access the application in your web browser at `http://localhost:8080`

7. Default login credentials (for lab/testing only):
   ```text
   username : admin
   password : admin
   ```

---

## Note / หมายเหตุ

- Developed for educational purposes and lab testing (e.g., GNS3 / Cisco IOS lab environments).
- พัฒนาขึ้นเพื่อการศึกษาและทดลองในสภาพแวดล้อม Lab เท่านั้น (เช่น GNS3 หรืออุปกรณ์จำลอง)
