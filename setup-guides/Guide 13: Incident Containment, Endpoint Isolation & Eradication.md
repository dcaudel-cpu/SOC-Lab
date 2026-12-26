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

## 🚨 Step 1: Process Containment, Network Sinkholing & Quarantine on `Win-DC01`

Open an **Administrator PowerShell** prompt on `Win-DC01` (`192.168.56.10`) and run the complete containment, DNS sinkholing, firewall blocking, quarantine, and persistence sweep script:

```powershell
# 1. Process Containment: Inspect and terminate hidden PowerShell processes
Write-Host "`n=== [1] PROCESS CONTAINMENT ===" -ForegroundColor Cyan
Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe' OR Name = 'cmd.exe'" |
    Select-Object ProcessId, ParentProcessId, Name, CommandLine |
    Format-Table -Wrap -AutoSize

Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe'" |
    Where-Object { $_.CommandLine -match "WindowStyle|c2-update-check|Invoice_Q4_2026" } |
    ForEach-Object {
        Write-Host "Terminating PID $($_.ProcessId): $($_.CommandLine)" -ForegroundColor Yellow
        Stop-Process -Id $_.ProcessId -Force
    }

# 2. Network Containment: Sinkhole malicious domains & block C2 IP
Write-Host "`n=== [2] NETWORK CONTAINMENT & DNS SINKHOLE ===" -ForegroundColor Cyan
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
ipconfig /flushdns | Out-Null

if (-not (Get-NetFirewallRule -DisplayName "IR-Block-Phish-C2-198.51.100.42" -ErrorAction SilentlyContinue)) {
    New-NetFirewallRule -DisplayName "IR-Block-Phish-C2-198.51.100.42" `
        -Direction Outbound `
        -RemoteAddress 198.51.100.42 `
        -Action Block `
        -Profile Any | Out-Null
}

Get-NetFirewallRule -DisplayName "IR-Block-Phish-C2*" | Select-Object DisplayName, Enabled, Direction, Action | Format-Table -AutoSize
Get-Content $hostsPath | Select-Object -Last 5

# 3. Eradication & Persistence Sweep: Hash, quarantine, and audit Run keys / Scheduled Tasks
Write-Host "`n=== [3] ARTIFACT QUARANTINE & PERSISTENCE AUDIT ===" -ForegroundColor Cyan
$quarantineDir = "C:\IR_Quarantine"
New-Item -ItemType Directory -Path $quarantineDir -Force | Out-Null

$searchPaths = @(
    "$env:USERPROFILE\Downloads\Invoice_Q4_2026.bat",
    "$env:USERPROFILE\Desktop\Invoice_Q4_2026.bat",
    "C:\Temp\Invoice_Q4_2026.bat"
)

$foundFile = $searchPaths | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($foundFile) {
    Get-FileHash $foundFile -Algorithm SHA256 | Format-Table -AutoSize
    Move-Item -Path $foundFile -Destination "$quarantineDir\Invoice_Q4_2026.bat.quarantined" -Force
    Write-Host "Quarantined $foundFile -> $quarantineDir\Invoice_Q4_2026.bat.quarantined" -ForegroundColor Green
} else {
    Write-Host "Invoice_Q4_2026.bat not found in Downloads, Desktop, or C:\Temp." -ForegroundColor Yellow
}

Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
                       "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run"

Get-ScheduledTask | Where-Object { $_.TaskPath -notlike "\Microsoft\*" } |
    Select-Object TaskName, TaskPath, State | Format-Table -AutoSize
```

<img width="1460" height="182" alt="image" src="https://github.com/user-attachments/assets/88ee3f09-cc9c-4349-9396-44babca19a98" />

<img width="1445" height="493" alt="image" src="https://github.com/user-attachments/assets/f964842c-2831-4313-af06-4cbe0008ad5e" />

<img width="1472" height="692" alt="image" src="https://github.com/user-attachments/assets/ac73fbd8-252f-4a9b-92fb-e8a941f4a41d" />




---

## 📊 Step 2: Post-Containment Verification in Wazuh SIEM

Return to **Wazuh Dashboard** (`https://192.168.56.101`) → **Threat Hunting → Events** and verify that containment actions were captured by Sysmon/Wazuh and that no new `WindowStyle` alerts are firing:

```text
# Verify containment actions and clean post-remediation telemetry on Win-DC01
agent.name: "Win-DC01" AND (rule.id: "100100" OR *IR_Quarantine* OR *hosts*)
```

### Incident Response Action Summary

| Response Phase | Target / Indicator | Action Taken | Verification Status |
| :--- | :--- | :--- | :--- |
| **Containment (Host)** | Hidden `powershell.exe` child process | Terminated PID via `Stop-Process -Force` | Verified via `Win32_Process` |
| **Containment (Network)** | `c2-update-check.company.local` / `unverified-sender-99.xyz` | Sinkholed to `0.0.0.0` in Windows `hosts` + DNS flush | Verified via `Get-Content` |
| **Containment (Firewall)** | `198.51.100.42` (Credential Harvesting IP) | Created outbound `Block` rule in Windows Defender Firewall | Verified via `Get-NetFirewallRule` |
| **Eradication** | `Invoice_Q4_2026.bat` (`SHA-256: a04f723d...`) | Hashed and moved to `C:\IR_Quarantine` | Verified via `Get-FileHash` |
| **Persistence Audit** | Registry `Run` keys & Scheduled Tasks | Audited `HKCU`/`HKLM` Run keys and non-Microsoft tasks | No unauthorized entries found |

> 📸 **Screenshot 2 — Wazuh Post-Containment Telemetry:** Capture the Wazuh Events timeline showing the containment commands executing and alert activity returning to baseline.

---

## 📋 Step 3: Incident Closure Report (`incident_report_8841.md`)

Document the completed response on Kali (`~/phishing-lab`) alongside `phish_lure_8841.eml` and `triage_report_8841.json` to close out the investigation lifecycle started in Guide 11:

```bash
cd ~/phishing-lab && cat << 'EOF' > ~/phishing-lab/incident_report_8841.md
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

> 📸 **Screenshot 3 — Incident Closure Report:** Capture the Kali terminal showing `incident_report_8841.md` saved and displayed in `~/phishing-lab`.

---

## 🔧 Troubleshooting & Lessons Learned

* **File Not Found:** The PowerShell script automatically checks `Downloads`, `Desktop`, and `C:\Temp` for `Invoice_Q4_2026.bat`. If you staged it elsewhere in Guide 11, add that path to `\$searchPaths`.
* **No Active Hidden PowerShell Process:** If the simulated payload already finished running before containment, `Get-CimInstance` will show no matching hidden process—simply capture that clean process table or re-trigger the benign test payload briefly if you want to capture an active termination.
* **Safe Lab Cleanup:** After capturing your screenshots, you can revert `Win-DC01` to your pre-phishing VirtualBox snapshot or remove the test firewall rule (`Remove-NetFirewallRule -DisplayName "IR-Block-Phish-C2-198.51.100.42"`) to keep your baseline clean for future labs.
