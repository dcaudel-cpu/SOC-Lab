# Guide 11: Phishing Email Triage & Endpoint Execution Analysis

This guide documents a complete Tier 1/Tier 2 SOC phishing investigation inside the isolated VirtualBox lab (`192.168.56.0/24`). Building on the endpoint telemetry and network hunting capabilities from Guides 02 and 09, it covers deploying a zero-dependency Python SMTP/webmail sandbox on **Kali**, performing static `.eml` header and payload forensics, tracing the resulting execution chain on **Win-DC01 (`Company.local`)** in **Wazuh SIEM**, and documenting a structured Tier 2 escalation report.

---

## 🎯 Objectives

* Deploy an isolated, zero-install Python SMTP/webmail sandbox (`local_mail_sandbox.py`) on Kali (`192.168.56.101`) so phishing lures never touch external mail servers or require NAT access.
* Craft and analyze a realistic `.eml` phishing lure targeting `Company.local` with forged authentication headers (`SPF`/`DKIM`/`DMARC` failures) and a benign simulated PowerShell/batch payload.
* Perform static header, URL, and attachment triage (`sha256sum`, header parsing, defanging) before executing the payload on `Win-DC01` (`192.168.56.10`).
* Correlate the endpoint execution chain in **Wazuh** (Sysmon Event IDs `1`, `11`, `22`) and map the intrusion to **MITRE ATT&CK** (`T1566.001`, `T1204.002`, `T1059.001`, `T1071.004`).

---

## 🛡️ Lab Safeguards & Isolation Rules

* **100% Host-Only Isolation:** Both VMs remain strictly on the Host-Only adapter (`192.168.56.0/24`). No NAT toggling, external binary downloads, or external SMTP relays are used.
* **Benign Simulation Payload:** The attachment executes a harmless local telemetry check (`whoami`, `hostname`, and a DNS lookup) rather than live malware, producing authentic Sysmon/Wazuh process trees without altering your hardened GPOs from Guide 05.
* **Snapshot Baseline:** Verify a clean snapshot exists on both `kali` and `Win-DC01` before starting.

---

## 🖥️ Step 1: Deploy Local Python Mail Sandbox & Craft the Phishing Lure

Create an isolated working directory (`~/phishing-lab`) and launch a lightweight local SMTP (`1025`) and Webmail (`8025`) listener bound to `192.168.56.101`:

```bash
mkdir -p ~/phishing-lab && cd ~/phishing-lab

cat << 'EOF' > ~/phishing-lab/local_mail_sandbox.py
import socketserver, threading, email
from http.server import HTTPServer, BaseHTTPRequestHandler
from email import policy

INBOX = []

class SMTPHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"220 company.local ESMTP Sandbox\r\n")
        data_mode, lines = False, []
        while True:
            line = self.rfile.readline()
            if not line: break
            if data_mode:
                if line.strip() == b".":
                    raw = b"".join(lines)
                    INBOX.append(email.message_from_bytes(raw, policy=policy.default))
                    self.wfile.write(b"250 OK\r\n")
                    data_mode, lines = False, []
                else:
                    lines.append(line)
            else:
                cmd = line.decode(errors="ignore").strip().upper()
                if cmd.startswith(("EHLO", "HELO", "MAIL FROM", "RCPT TO")):
                    self.wfile.write(b"250 OK\r\n")
                elif cmd == "DATA":
                    self.wfile.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                    data_mode = True
                elif cmd == "QUIT":
                    self.wfile.write(b"221 Bye\r\n")
                    break

class WebHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/download" and INBOX:
            for part in INBOX[-1].iter_attachments():
                self.send_response(200)
                self.send_header("Content-Disposition", f'attachment; filename="{part.get_filename()}"')
                self.end_headers()
                self.wfile.write(part.get_payload(decode=True))
                return
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        if not INBOX:
            self.wfile.write(b"<h2>Lab Webmail Inbox (0 messages)</h2>")
            return
        m = INBOX[-1]
        html = f"""<html><body style='font-family:sans-serif;max-width:750px;margin:30px auto'>
        <h2>Lab Webmail Inbox (1 message)</h2><hr>
        <p><b>Subject:</b> {m['Subject']}<br><b>From:</b> {m['From']}<br>
        <b>To:</b> {m['To']}<br><b>Reply-To:</b> {m['Reply-To']}</p><hr>
        <pre>{m.get_body(preferencelist=('plain',)).get_content()}</pre><hr>
        <p><b>Attachment:</b> <a href='/download'>Invoice_Q4_2026.bat</a></p></body></html>"""
        self.wfile.write(html.encode())
    def log_message(self, *args): pass

threading.Thread(target=socketserver.ThreadingTCPServer(("192.168.56.101", 1025), SMTPHandler).serve_forever, daemon=True).start()
print("[+] Local SMTP (1025) and Webmail UI (http://192.168.56.101:8025) running...")
HTTPServer(("192.168.56.101", 8025), WebHandler).serve_forever()
EOF

nohup python3 ~/phishing-lab/local_mail_sandbox.py > ~/mail_sandbox.log 2>&1 &
sleep 1 && ss -tulpn | grep -E "1025|8025"
```

### Build the Simulated Payload & `.eml` File

Generate a benign simulated invoice script (`Invoice_Q4_2026.bat`) and deliver the raw `.eml` phishing lure into the local sandbox:

```bash
cat << 'EOF' > ~/phishing-lab/Invoice_Q4_2026.bat
@echo off
powershell.exe -NoProfile -WindowStyle Hidden -Command "whoami; hostname; Resolve-DnsName c2-update-check.company.local -ErrorAction SilentlyContinue"
echo Invoice document failed to render. Please contact IT Support.
pause
EOF

python3 - << 'EOF'
import smtplib
from email.message import EmailMessage

lure_url = "http" + "://198.51.100.42/auth/login?session=8841"

msg = EmailMessage()
msg["Subject"] = "URGENT: Overdue Q4 Wire Transfer Verification #8841"
msg["From"] = "Accounts Payable <billing@corp-vendor-support.com>"
msg["To"] = "finance.user@company.local"
msg["Reply-To"] = "audit-release@external-mail-relay.net"
msg["Return-Path"] = "<bounce@unverified-sender-99.xyz>"
msg["Authentication-Results"] = "company.local; spf=fail (sender IP 198.51.100.42); dkim=none; dmarc=fail"
msg["Received"] = "from mail.unverified-sender-99.xyz (198.51.100.42) by mail.company.local with ESMTP id 94A1F2"

msg.set_content(
    "Hello,\n\n"
    "Please review the attached Q4 invoice verification batch before 4:00 PM CST to avoid late settlement holds.\n"
    f"Portal backup link: {lure_url}\n\n"
    "Regards,\nVendor Billing Operations"
)

with open("Invoice_Q4_2026.bat", "rb") as f:
    msg.add_attachment(f.read(), maintype="application", subtype="x-bat", filename="Invoice_Q4_2026.bat")

with open("phish_lure_8841.eml", "wb") as out:
    out.write(bytes(msg))

with smtplib.SMTP("192.168.56.101", 1025) as s:
    s.send_message(msg)

print("[+] Saved phish_lure_8841.eml and delivered to local Webmail inbox.")
EOF
```

<img width="1633" height="315" alt="image" src="https://github.com/user-attachments/assets/4a352b77-79e3-4fac-b370-d6f1d2b3b630" />


---

## 🔍 Step 2: Static `.eml` Header, URL & Attachment Triage

Before opening any attachment on an endpoint, extract and defang all indicators from the raw `.eml` file:

```bash
cd ~/phishing-lab

# 1. Inspect raw routing and authentication headers
grep -E "^(From|To|Reply-To|Return-Path|Received|Authentication-Results|Subject):" phish_lure_8841.eml

# 2. Extract and defang embedded URLs/IPs for safe reporting
grep -Eo "(http|https)://[a-zA-Z0-9./?=_-]*" phish_lure_8841.eml | sed 's/http/hxxp/g; s/\./[.]/g'

# 3. Generate SHA-256 hash of the attachment
sha256sum Invoice_Q4_2026.bat
```

### Key Triage Findings (IOC Summary)

| Indicator Type | Raw Value | Defanged / Safe Value | Forensic Significance |
| :--- | :--- | :--- | :--- |
| **Display Sender (`From`)** | `billing@corp-vendor-support.com` | `billing@corp-vendor-support[.]com` | Spoofed vendor brand display identity |
| **Return-Path / Reply-To** | `audit-release@external-mail-relay.net` | `audit-release@external-mail-relay[.]net` | Domain mismatch indicating reply/credential hijacking |
| **Originating IP** | `198.51.100.42` | `198[.]51[.]100[.]42` | Failed `SPF` (`spf=fail`) and `DMARC` (`dmarc=fail`) |
| **Embedded URL** | `http://198.51.100` | `hxxp://198[.]51[.]100[.]42/auth/login?session=8841` | Direct IP-hosted credential harvesting URI |
| **Attachment Hash** | `Invoice_Q4_2026.bat` | `a04f723dd67a132e3052109ece82c74a9558a893203dbf26b98b7225bfeca824` | Executable batch script masquerading as a financial document |


<img width="1173" height="904" alt="Screenshot 2026-12-22 225049" src="https://github.com/user-attachments/assets/ce375c39-ab26-45a1-902d-2473beb2abc5" />


---

## 💻 Step 3: Simulate User Execution on `Win-DC01`

To verify how endpoint telemetry captures a user clicking the lure:

1. On **Win-DC01** (`192.168.56.10`), open a browser and navigate to `http://192.168.56.101:8025`.
2. Open the phishing email, download `Invoice_Q4_2026.bat` to `C:\Users\Administrator\Downloads\`, and double-click it to run.
3. Observe the simulated `cmd.exe` -> `powershell.exe` execution chain and DNS query (`c2-update-check.company.local`).

<img width="1139" height="709" alt="image" src="https://github.com/user-attachments/assets/c62235f7-1923-45e5-9378-d97772d8fccb" />


---

## 🚨 Step 4: Hunt & Correlate Telemetry in Wazuh SIEM

Open the **Wazuh Dashboard** on Kali (`https://192.168.56.101`) and pivot to **Threat Hunting / Events** filtered on `agent.name: "Win-DC01"`.

Run queries to reconstruct the full process tree:

```text
# 1. Search for suspicious PowerShell execution spawned by cmd.exe
data.win.eventdata.image: *powershell.exe* AND data.win.eventdata.parentImage: *cmd.exe*

# 2. Search for the file creation in Downloads (Sysmon Event ID 11)
data.win.system.eventID: "11" AND data.win.eventdata.targetFilename: *Invoice_Q4_2026.bat*

# 3. Search for the outbound DNS query (Sysmon Event ID 22)
data.win.system.eventID: "22" AND data.win.eventdata.queryName: *c2-update-check.company.local*
```


### MITRE ATT&CK Mapping

| Stage | Technique ID | Technique Name | Telemetry Evidence |
| :--- | :--- | :--- | :--- |
| **Initial Access** | `T1566.001` | Phishing: Spearphishing Attachment | `Invoice_Q4_2026.bat` written to `Downloads` (`Sysmon ID 11`) |
| **Execution** | `T1204.002` | User Execution: Malicious File | `explorer.exe` -> `cmd.exe` running `Invoice_Q4_2026.bat` (`Sysmon ID 1`) |
| **Execution** | `T1059.001` | Command and Scripting Interpreter: PowerShell | `cmd.exe` spawning `powershell.exe -NoProfile -WindowStyle Hidden` |
| **Command & Control** | `T1071.004` | Application Layer Protocol: DNS | `powershell.exe` querying `c2-update-check.company.local` (`Sysmon ID 22`) |

<img width="1703" height="1020" alt="image" src="https://github.com/user-attachments/assets/af82b5e3-9c43-4ad7-8d06-316e0c0126b2" />


---

## 📋 Step 5: SOC Tier 2 Escalation Summary

```text
INCIDENT SUMMARY: Confirmed Phishing Execution on Win-DC01 (Company.local)
Severity: High | Status: Contained (Isolated Lab)
-------------------------------------------------------------------
1. Detection Source: User-reported suspicious email + Wazuh Sysmon Process Creation alert.
2. Root Cause: Spoofed vendor invoice email (from 198[.]51[.]100[.]42, SPF/DMARC fail) delivered malicious batch attachment (Invoice_Q4_2026.bat) executed by user.
3. Host Impact: Win-DC01 spawned hidden PowerShell process and attempted DNS resolution to c2-update-check[.]company[.]local.
4. Containment & Next Steps:
   - Quarantined Invoice_Q4_2026.bat (SHA-256: a04f723dd67a132e3052109ece82c74a9558a893203dbf26b98b7225bfeca824) from Downloads.
   - Blocked sender IP 198[.]51[.]100[.]42, domain unverified-sender-99[.]xyz, and C2 domain c2-update-check[.]company[.]local.
   - Escalated to Tier 2 for automated IOC enrichment and credential-exposure hunting (Guide 12).
```

---

## 🔧 Troubleshooting & Lessons Learned

* **Local Webmail Port Binding:** If `Win-DC01` cannot reach `http://192.168.56.101:8025`, verify `local_mail_sandbox.py` is running via `ss -tulpn | grep -E "1025|8025"` and confirm Kali is on the Host-Only adapter (`192.168.56.101`).
* **Active Response Interference (Guide 06):** Because this simulation originates from Kali (`192.168.56.101`) over HTTP (`8025`) rather than triggering your brute-force Active Response threshold, `Win-DC01` will not block your Kali management IP during testing.
