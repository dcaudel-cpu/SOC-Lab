# Guide 11: Phishing Email Triage & Endpoint Execution Analysis

This guide documents a complete Tier 1/Tier 2 SOC phishing investigation inside the isolated VirtualBox lab (`192.168.56.0/24`). Building on the endpoint telemetry and network hunting capabilities from Guides 02 and 09, it covers delivering a simulated phishing email locally via **Mailpit**, performing static `.eml` header and payload forensics on **Kali**, tracing the resulting execution chain on **Win-DC01 (`Company.local`)** in **Wazuh SIEM**, and documenting a structured Tier 2 escalation report.

---

## 🎯 Objectives

* Deploy an isolated local SMTP/webmail sandbox (**Mailpit**) on Kali (`192.168.56.101`) so phishing lures never touch external mail servers.
* Craft and analyze a realistic `.eml` phishing lure targeting `Company.local` with forged authentication headers (`SPF`/`DKIM`/`DMARC` failures) and a benign simulated PowerShell/batch payload.
* Perform static header, URL, and attachment triage (`sha256sum`, header parsing, defanging) before executing the payload on `Win-DC01` (`192.168.56.10`).
* Correlate the endpoint execution chain in **Wazuh** (Sysmon Event IDs `1`, `11`, `22`) and map the intrusion to **MITRE ATT&CK** (`T1566.001`, `T1204.002`, `T1059.001`, `T1071.004`).

---

## 🛡️ Lab Safeguards & Isolation Rules

* **Zero External SMTP Traffic:** Keep Kali attached strictly to the Host-Only adapter (`192.168.56.101`) once Mailpit is installed. Never route test lures through commercial providers (Gmail, Outlook) or ISP relays.
* **Benign Simulation Payload:** The attachment executes a harmless local telemetry check (`whoami`, `hostname`, and a DNS lookup) rather than live malware, producing authentic Sysmon/Wazuh process trees without altering your hardened GPOs from Guide 05.
* **Snapshot Baseline:** Verify a clean snapshot exists on both `kali` and `Win-DC01` before starting.

---

## 🖥️ Step 1: Deploy Local Mailpit Sandbox & Craft the Phishing Lure

Run **Mailpit** on Kali to act as an isolated internal mail server and webmail client on `192.168.56.101` (temporarily enable NAT on Kali if you need internet access to download the binary, then switch back to Host-Only):

```bash
# Install Mailpit
sudo sh < <(curl -sL https://githubusercontent.com)

# Bind SMTP (1025) and Web UI (8025) to the Host-Only interface
mailpit --smtp 192.168.56.101:1025 --listen 192.168.56.101:8025 &
Use code with caution.

Build the Simulated Payload & .eml File

Create an isolated working directory (~/phishing-lab) and generate a benign simulated invoice script (Invoice_Q4_2026.bat) that triggers realistic endpoint telemetry when opened:
bash
mkdir -p ~/phishing-lab && cd ~/phishing-lab

cat << 'EOF' > Invoice_Q4_2026.bat
@echo off
powershell.exe -NoProfile -WindowStyle Hidden -Command "whoami; hostname; Resolve-DnsName c2-update-check.company.local -ErrorAction SilentlyContinue"
echo Invoice document failed to render. Please contact IT Support.
pause
EOF
Use code with caution.
Generate a raw .eml phishing message targeting Company.local with mismatched From / Return-Path headers, failed SPF/DMARC authentication results, and the Base64-encoded attachment:
bash
python3 - << 'EOF'
import smtplib
from email.message import EmailMessage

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
    "Portal backup link: http://198.51.100"
    "Regards,\nVendor Billing Operations"
)

with open("Invoice_Q4_2026.bat", "rb") as f:
    msg.add_attachment(f.read(), maintype="application", subtype="x-bat", filename="Invoice_Q4_2026.bat")

with open("phish_lure_8841.eml", "wb") as out:
    out.write(bytes(msg))

with smtplib.SMTP("192.168.56.101", 1025) as s:
    s.send_message(msg)

print("[+] Saved phish_lure_8841.eml and delivered to local Mailpit inbox.")
EOF

📸 Screenshot 1 — Mailpit Phishing Lure Delivery: Open http://192.168.56.101:8025 in your browser and capture the Mailpit Web UI showing the delivered email (URGENT: Overdue Q4 Wire Transfer Verification #8841) with the attachment visible.

🔍 Step 2: Static .eml Header, URL & Attachment Triage

Before opening any attachment on an endpoint, extract and defang all indicators from the raw .eml file:
bash
cd ~/phishing-lab

# 1. Inspect raw routing and authentication headers
grep -E "^(From|To|Reply-To|Return-Path|Received|Authentication-Results|Subject):" phish_lure_8841.eml

# 2. Extract and defang embedded URLs/IPs for safe reporting
grep -Eo "(http|https)://[a-zA-Z0-9./?=_-]*" phish_lure_8841.eml | sed 's/http/hxxp/g; s/\./[.]/g'

# 3. Generate SHA-256 hash of the attachment
sha256sum Invoice_Q4_2026.bat
Use code with caution.

Key Triage Findings (IOC Summary)


Indicator Type	Raw Value	Defanged / Safe Value	Forensic Significance
Display Sender (From)
	billing@corp-vendor-support.com	billing@corp-vendor-support[.]com	Spoofed vendor brand display identity
Return-Path / Reply-To
	audit-release@external-mail-relay.net	audit-release@external-mail-relay[.]net	Domain mismatch indicating reply/credential hijacking
Originating IP
	198.51.100.42	198[.]51[.]100[.]42	Failed SPF (spf=fail) and DMARC (dmarc=fail)
Embedded URL
	http://198.51.100	hxxp://198[.]51[.]100[.]42/auth/login?session=8841	Direct IP-hosted credential harvesting URI
Attachment Hash
	Invoice_Q4_2026.bat	<RECORD_SHA256_HASH>	Executable batch script masquerading as a financial document

📸 Screenshot 2 — Static .eml Header & IOC Extraction: Capture your Kali terminal output showing the extracted headers (spf=fail, dmarc=fail, Reply-To mismatch), defanged URL, and sha256sum hash.

💻 Step 3: Simulate User Execution on Win-DC01

To verify how endpoint telemetry captures a user clicking the lure:
1. On Win-DC01 (192.168.56.10), open a browser and navigate to http://192.168.56.101:8025.
2. Open the phishing email, download Invoice_Q4_2026.bat to C:\Users\Administrator\Downloads\, and double-click it to run.
3. Observe the simulated cmd.exe -> powershell.exe execution chain and DNS query (c2-update-check.company.local).
📸 Screenshot 3 — Endpoint Lure Execution: Capture the Win-DC01 desktop showing the downloaded .bat attachment executing from the user's Downloads folder.

🚨 Step 4: Hunt & Correlate Telemetry in Wazuh SIEM

Open the Wazuh Dashboard on Kali (https://192.168.56.101) and pivot to Threat Hunting / Events filtered on agent.name: "Win-DC01".
Run queries to reconstruct the full process tree:
text
# 1. Search for suspicious PowerShell execution spawned by cmd.exe
data.win.eventdata.image: *powershell.exe* AND data.win.eventdata.parentImage: *cmd.exe*

# 2. Search for the file creation in Downloads (Sysmon Event ID 11)
data.win.system.eventID: "11" AND data.win.eventdata.targetFilename: *Invoice_Q4_2026.bat*

# 3. Search for the outbound DNS query (Sysmon Event ID 22)
data.win.system.eventID: "22" AND data.win.eventdata.queryName: *c2-update-check.company.local*
Use code with caution.

MITRE ATT&CK Mapping


Stage	Technique ID	Technique Name	Telemetry Evidence
Initial Access
	T1566.001	Phishing: Spearphishing Attachment	Invoice_Q4_2026.bat written to Downloads (Sysmon ID 11)
Execution
	T1204.002	User Execution: Malicious File	explorer.exe -> cmd.exe running Invoice_Q4_2026.bat (Sysmon ID 1)
Execution
	T1059.001	Command and Scripting Interpreter: PowerShell	cmd.exe spawning powershell.exe -NoProfile -WindowStyle Hidden
Command & Control
	T1071.004	Application Layer Protocol: DNS	powershell.exe querying c2-update-check.company.local (Sysmon ID 22)

📸 Screenshot 4 — Wazuh Process Tree & Telemetry: Capture the Wazuh Threat Hunting event view expanded to show the ParentImage (cmd.exe), Image (powershell.exe), and CommandLine arguments on Win-DC01.

📋 Step 5: SOC Tier 2 Escalation Summary

text
INCIDENT SUMMARY: Confirmed Phishing Execution on Win-DC01 (Company.local)
Severity: High | Status: Contained (Isolated Lab)
-------------------------------------------------------------------
1. Detection Source: User-reported suspicious email + Wazuh Sysmon Process Creation alert.
2. Root Cause: Spoofed vendor invoice email (from 198[.]51[.]100[.]42, SPF/DMARC fail) delivered malicious batch attachment (Invoice_Q4_2026.bat) executed by user.
3. Host Impact: Win-DC01 spawned hidden PowerShell process and attempted DNS resolution to c2-update-check[.]company[.]local.
4. Containment & Next Steps:
   - Quarantined Invoice_Q4_2026.bat (SHA-256: <RECORD_SHA256_HASH>) from Downloads.
   - Blocked sender IP 198[.]51[.]100[.]42, domain unverified-sender-99[.]xyz, and C2 domain c2-update-check[.]company[.]local.
   - Escalated to Tier 2 for automated IOC enrichment and credential-exposure hunting (Guide 12).


🔧 Troubleshooting & Lessons Learned

• Mailpit Port Binding: If Win-DC01 cannot reach http://192.168.56.101:8025, verify Mailpit was launched with --listen 192.168.56.101:8025 (not 127.0.0.1:8025) and check ss -tulpn | grep 8025 on Kali.
• Active Response Interference (Guide 06): Because this simulation originates from Kali (192.168.56.101) over HTTP (8025) rather than triggering your brute-force Active Response threshold, Win-DC01 will not block your Kali management IP during testing.

