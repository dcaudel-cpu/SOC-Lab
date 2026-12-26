# Guide 13: Incident Containment, Endpoint Isolation & Eradication

This guide documents Tier 2/Tier 3 incident response actions inside the isolated VirtualBox lab (`192.168.56.0/24`). Picking up directly from the **True Positive** Tier 2 escalation in **Guide 12** (`triage_report_8841.json`), it covers terminating malicious PowerShell processes on `Win-DC01`, sinkholing simulated C2 domains, blocking malicious outbound IPs, quarantining the `.bat` dropper, verifying clean host telemetry in **Wazuh SIEM**, and generating a formal Incident Response summary.

---

## 🎯 Objectives

* **Contain Active Execution:** Identify and terminate the hidden PowerShell process spawned by `Invoice_Q4_2026.bat` on `Win-DC01` (`192.168.56.10`).
* **Block C2 & Phishing Infrastructure:** Sinkhole `c2-update-check.company.local` and `unverified-sender-99.xyz` on `Win-DC01` and block outbound traffic to `198.51.100.42` in Windows Defender Firewall.
* **Eradicate Artifacts & Persistence:** Hash, quarantine, and remove `Invoice_Q4_2026.bat` from user directories, and audit Scheduled Tasks and Registry `Run` keys for unauthorized persistence.
* **Verify Recovery in Wazuh:** Confirm process termination and clean post-remediation telemetry in **Wazuh SIEM** before closing the incident ticket.

---

## 🛡️ Lab Safeguards & Isolation Rules

* **Preserve Host-Only Management Access:** Never block `192.168.56.101` (Kali / Wazuh Manager) or TCP ports `1514`/`1515` on `Win-DC01`, or you will sever Wazuh agent telemetry during containment.
* **Evidence Preservation Before Deletion:** Always record the SHA-256 hash and move malicious artifacts to a restricted quarantine folder (`C:\IR_Quarantine`) before removing them from active user directories.

---

## 🚨 Step 1: Process Containment on `Win-DC01`

Open an **Administrator PowerShell** prompt on `Win-DC01` (`192.168.56.10`) to inspect active `powershell.exe` and `cmd.exe` command lines and terminate any hidden execution spawned from the phishing lure:

---
# 1. Inspect running PowerShell and CMD processes with full command lines
```
Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe' OR Name = 'cmd.exe'" |
    Select-Object ProcessId, ParentProcessId, Name, CommandLine |
    Format-Table -Wrap -AutoSize
```

# 2. Terminate hidden PowerShell processes matching the phishing payload

```
Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" |
    Where-Object { $_.CommandLine -match "WindowStyle|c2-update-check|Invoice_Q4_2026" } |
    ForEach-Object {
        Write-Host "Terminating PID $($_.ProcessId): $($_.CommandLine)" -ForegroundColor Yellow
        Stop-Process -Id $_.ProcessId -Force
    }
```

📸 Screenshot 1 — Process Inspection & Termination: Capture the Win-DC01 PowerShell terminal showing the process command line audit and termination output.

---
🧱 Step 2: Network Containment & DNS Sinkholing

Prevent any follow-on C2 beacons to c2-update-check.company.local, unverified-sender-99.xyz, or 198.51.100.42 (identified in local_ti_feed.json during Guide 12) using local hosts sinkholing and Windows Defender Firewall:
---

# 1. Sinkhole malicious domains in the local Windows hosts file

---

```
$hostsPath = "$env:SystemRoot\System32\drivers\etc\hosts"
$sinkholeEntries = @(
    "0.0.0.0 c2-update-check.company.local",
    "0.0.0.0 unverified-sender-99.xyz"
)

foreach ($entry in $sinkholeEntries) {
    if (-not (Select-String -Path $hostsPath -Pattern ([regex]::Escape($entry)) -Quiet)) {
        Add-Content -Path $hostsPath -Value $entry
    }
}
ipconfig /flushdns

```
# 2. Block outbound traffic to the phishing C2 IP (198.51.100.42)

```Powershell
New-NetFirewallRule -DisplayName "IR-Block-Phish-C2-198.51.100.42" `
    -Direction Outbound `
    -RemoteAddress 198.51.100.42 `
    -Action Block `
    -Profile Any

```

# 3. Verify containment rules and hosts entries

```Powershell
Get-NetFirewallRule -DisplayName "IR-Block-Phish-C2*" | Select-Object DisplayName, Enabled, Direction, Action
Get-Content $hostsPath | Select-Object -Last 5

```

📸 Screenshot 2 — Network Containment Verification: Capture the PowerShell output confirming the active outbound firewall block rule and updated hosts sinkhole entries.

---
🧹 Step 3: Artifact Quarantine & Persistence Sweep

Quarantine the malicious .bat dropper, confirm its SHA-256 hash matches triage_report_8841.json (a04f723dd67a132e3052109ece82c74a9558a893203dbf26b98b7225bfeca824), and audit common persistence locations (Run keys and Scheduled Tasks):

---

# 1. Create a restricted quarantine directory and move the payload
$quarantineDir = "C:\IR_Quarantine"
New-Item -ItemType Directory -Path $quarantineDir -Force | Out-Null

---

```
$lureFile = "$env:USERPROFILE\Downloads\Invoice_Q4_2026.bat"
if (Test-Path $lureFile) {
    Get-FileHash $lureFile -Algorithm SHA256
    Move-Item -Path $lureFile -Destination "$quarantineDir\Invoice_Q4_2026.bat.quarantined" -Force
    Write-Host "Payload quarantined successfully." -ForegroundColor Green
} else {
    Write-Host "Payload not found at $lureFile — check staging path." -ForegroundColor Cyan
}

```

---

# 2. Audit Registry Run keys for unauthorized persistence
Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
                       "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run"

# 3. Audit non-Microsoft Scheduled Tasks
Get-ScheduledTask | Where-Object { $_.TaskPath -notlike "\Microsoft\*" } |
    Select-Object TaskName, TaskPath, State


---

📸 Screenshot 3 — Quarantine & Persistence Audit: Capture the Get-FileHash output (a04f723d...), quarantine confirmation, and clean persistence audit results.

---

📊 Step 4: Post-Containment Verification in Wazuh SIEM

---

Return to Wazuh Dashboard (https://192.168.56.101) → Threat Hunting → Events and verify that containment actions were captured by Sysmon/Wazuh and that no new WindowStyle alerts are firing:


Incident Response Action Summary
---

Response Phase	Target / Indicator	Action Taken	Verification Status
Containment (Host)
	Hidden powershell.exe child process	Terminated PID via Stop-Process -Force	Verified via Win32_Process
Containment (Network)
	c2-update-check.company.local / unverified-sender-99.xyz	Sinkholed to 0.0.0.0 in Windows hosts + DNS flush	Verified via Get-Content
Containment (Firewall)
	198.51.100.42 (Credential Harvesting IP)	Created outbound Block rule in Windows Defender Firewall	Verified via Get-NetFirewallRule
Eradication
	Invoice_Q4_2026.bat (SHA-256: a04f723d...)	Hashed and moved to C:\IR_Quarantine	Verified via Get-FileHash
Persistence Audit
	Registry Run keys & Scheduled Tasks	Audited HKCU/HKLM Run keys and non-Microsoft tasks	No unauthorized entries found

---

📸 Screenshot 4 — Wazuh Post-Containment Telemetry: Capture the Wazuh Events timeline showing the containment commands executing and alert activity returning to baseline.

---
📋 Step 5: Incident Closure Report (incident_report_8841.md)

Document the completed response on Kali (~/phishing-lab) alongside phish_lure_8841.eml and triage_report_8841.json to close out the investigation lifecycle started in Guide 11:

---

```
cd ~/phishing-lab

cat << 'EOF' > ~/phishing-lab/incident_report_8841.md
# Incident Response Summary — Case #8841

- **Status:** Closed — Contained & Eradicated
- **Affected Host:** Win-DC01 (`192.168.56.10`)
- **Analyst Workstation:** Kali (`192.168.56.101`)
- **Initial Vector:** Phishing email (`phish_lure_8841.eml`) delivering `Invoice_Q4_2026.bat` (`SHA-256: a04f723dd67a132e3052109ece82c74a9558a893203dbf26b98b7225bfeca824`)
- **Containment Actions:** Terminated hidden `powershell.exe` execution; sinkholed `c2-update-check.company.local` and `unverified-sender-99.xyz`; blocked outbound traffic to `198.51.100.42`.
- **Eradication & Recovery:** Quarantined `.bat` dropper to `C:\IR_Quarantine`; audited Registry `Run` keys and Scheduled Tasks with zero unauthorized persistence; verified baseline telemetry in Wazuh SIEM.
EOF

ls -lh ~/phishing-lab/incident_report_8841.md && cat ~/phishing-lab/incident_report_8841.md

```

📸 Screenshot 5 — Incident Closure Report: Capture the Kali terminal showing incident_report_8841.md saved and displayed in ~/phishing-lab.

---


🔧 Troubleshooting & Lessons Learned

• File Not Found in Downloads: If Invoice_Q4_2026.bat was staged on the Desktop or C:\Temp during Guide 11, update $lureFile in Step 3 to match the exact path where you staged it.
• No Active Hidden PowerShell Process in Step 1: If the simulated payload already finished running before Step 1, Get-CimInstance will show no matching hidden process—simply capture that clean process table for Screenshot 1 or re-trigger the benign test payload briefly if you want to capture an active termination.
• Safe Lab Cleanup: After capturing your screenshots, you can revert Win-DC01 to your pre-phishing VirtualBox snapshot or remove the test firewall rule (Remove-NetFirewallRule -DisplayName "IR-Block-Phish-C2-198.51.100.42") to keep your baseline clean for future labs.
