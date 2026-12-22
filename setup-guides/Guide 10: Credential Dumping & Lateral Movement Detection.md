# Guide 10: Credential Dumping & Lateral Movement Detection

**Date:** December 21, 2026  
**Attacker & SIEM Host:** Kali Linux (`192.168.56.101`)  
**Target Domain Controller:** `Win-DC01` / `DC-COMPANY` (`Company.local` – `192.168.56.10`)  
**MITRE ATT&CK Coverage:** `T1003.002` (OS Credential Dumping: Security Account Manager), `T1003.003` (OS Credential Dumping: NTDS), `T1021.006` (Remote Services: Windows Remote Management), `T1047` (Windows Management Instrumentation)

---

## 🎯 Objective

Extend detection engineering to **Active Directory credential dumping and remote lateral movement**. Because earlier lab rules already covered `comsvcs.dll` LSASS dumps (`Rule 100202`) and SMB service execution (`Rule 100204`), we engineer two complementary Wazuh detection rules (`Rules 100208`–`100209`) targeting **Registry hive / `NTDS.dit` credential extraction** (`reg.exe`, `ntdsutil.exe`, `vssadmin.exe`) and **WinRM / WMI remote execution** (`wsmprovhost.exe`, `WmiPrvSE.exe`), simulate both techniques safely in the isolated lab, and validate the detections in Wazuh Threat Hunting.

---

## 🛠️ Phase 1: Verify Sysmon Telemetry & Engineer Detection Rules

1. **Verify Sysmon Process Creation (`Event ID 1`) Logging on `Win-DC01` (PowerShell as Administrator):**
   ```powershell
   sysmon64.exe -c | Select-String "ProcessCreate"
   ```

2. **Append `Rule 100208` and `Rule 100209` to `/var/ossec/etc/rules/local_rules.xml` on Kali:**
   *(Note: `Rule 100208` chains off both Wazuh's built-in SAM dump rule `92026` and our custom Sysmon Event ID 1 baseline rule `100100` so `reg.exe`, `ntdsutil.exe`, and `vssadmin.exe` credential extraction commands are captured cleanly without rule-precedence conflicts.)*
   ```bash
   sudo tee -a /var/ossec/etc/rules/local_rules.xml << 'EOF'

   <group name="active_directory,credential_access,lateral_movement,">
     <!-- Detect Registry Hive / NTDS.dit / Volume Shadow Copy Credential Dumping (Sysmon Event ID 1) -->
     <rule id="100208" level="14">
       <if_sid>92026,100100</if_sid>
       <field name="win.eventdata.image" type="pcre2">(?i)\\(reg|ntdsutil|vssadmin)\.exe$</field>
       <field name="win.eventdata.commandLine" type="pcre2">(?i)(save\s+hklm\\(sam|system|security)|ac\s+i\s+ntds|ifm|list\s+shadows|create\s+shadow)</field>
       <mitre>
         <id>T1003.002</id>
         <id>T1003.003</id>
       </mitre>
       <description>Credential Access: Registry Hive / NTDS.dit Shadow Copy Dump Attempt ($(win.eventdata.commandLine))</description>
     </rule>

     <!-- Detect Lateral Movement via WMI / WinRM Remote Command Execution -->
     <rule id="100209" level="12">
       <if_group>sysmon_event1</if_group>
       <field name="win.eventdata.parentImage" type="pcre2">(?i)(wsmprovhost|WmiPrvSE)\.exe</field>
       <mitre>
         <id>T1021.006</id>
         <id>T1047</id>
       </mitre>
       <description>Lateral Movement: Remote WMI/WinRM Execution ($(win.eventdata.parentImage) spawned $(win.eventdata.image))</description>
     </rule>
   </group>
   EOF
   ```

3. **Validate XML syntax and restart `wazuh-manager`:**
   ```bash
   sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager
   ```

---

## 📡 Phase 2: Simulate Credential Dumping & WinRM Lateral Movement

1. **Simulate Active Directory `NTDS.dit` / Registry Credential Dumping on `Win-DC01` (PowerShell as Administrator):**
   * Run `ntdsutil.exe` with Install From Media (`ac i ntds` / `ifm`) arguments—and/or `reg.exe save HKLM\SAM`—to trigger Sysmon `Event ID 1` (`Rule 100208`):
   ```powershell
   # Simulate NTDS.dit extraction attempt via ntdsutil.exe (triggers Rule 100208)
   ntdsutil.exe "ac i ntds" "ifm" "quit" "quit"

   # Optional: Registry SAM hive export simulation (also caught by Rule 92026 / 100208)
   reg.exe save HKLM\SAM C:\Windows\Temp\sam_test.hiv /y
   Remove-Item -Path C:\Windows\Temp\sam_test.hiv -Force -ErrorAction SilentlyContinue
   ```

2. **Simulate Remote Lateral Movement from `Kali` (`192.168.56.101`) using `Evil-WinRM`:**
   * Authenticate as the domain administrator (`Administrator`) against `Win-DC01` (`192.168.56.10`) over WinRM (`TCP 5985`) and run `whoami` inside the remote session—causing `wsmprovhost.exe` to spawn `whoami.exe` and trigger **`Rule 100209`**:
   ```bash
   evil-winrm -i 192.168.56.10 -u Administrator
   ```
   * Inside the `*Evil-WinRM*` prompt, run:
   ```powershell
   whoami
   exit
   ```

   <img width="1711" height="429" alt="image" src="https://github.com/user-attachments/assets/319d3530-3ca6-4572-bb46-ffef56155aa0" />

---

## 🔍 Phase 3: Credential Access & Lateral Movement Validation in Wazuh

1. **Inspect Alerts in Wazuh Threat Hunting:**
   * Navigate to **Explore > Threat Hunting** (`Win-DC01` → **Events** tab) and filter for:
     ```text
     rule.id:(100208 OR 100209)
     ```
   * Expand one **`Rule 100208`** alert and one **`Rule 100209`** alert to verify the forensic telemetry:
     * **`Rule 100208` (`Sysmon Event ID 1`):** Shows `win.eventdata.image` (`ntdsutil.exe` / `reg.exe`) and the full credential extraction `win.eventdata.commandLine`.
     * **`Rule 100209` (`Sysmon Event ID 1`):** Shows `win.eventdata.parentImage` (`C:\Windows\System32\wsmprovhost.exe`) spawning `whoami.exe` over WinRM.

   <img width="1702" height="936" alt="image" src="https://github.com/user-attachments/assets/d3b67967-8219-4ec6-8d7b-42ec841163d0" />

2. **Clean Up Lab Artifacts:**
   * Confirm no temporary hive files remain in `C:\Windows\Temp` on `Win-DC01`:
     ```powershell
     Test-Path "C:\Windows\Temp\sam_test.hiv"
     ```

---

## 📝 Key Lessons Learned

1. **Handling Wazuh Rule Precedence (`<if_sid>` Chaining):** Built-in high-severity Wazuh rules (such as `Rule 92026` for `reg.exe` SAM dumps) evaluate before generic custom process-creation rules (`Rule 100100`); chaining custom rules off both SIDs (`<if_sid>92026,100100</if_sid>`) guarantees consistent alerting across multiple dumping tools (`reg.exe`, `ntdsutil.exe`, `vssadmin.exe`).
2. **Detecting WinRM & WMI Lateral Movement (`wsmprovhost.exe` / `WmiPrvSE.exe`):** While SMB lateral movement (`PsExec` / `smbexec`) spawns child processes under `services.exe`, WinRM (`Evil-WinRM` / PowerShell Remoting) and WMI (`wmiexec`) execute commands under `wsmprovhost.exe` and `WmiPrvSE.exe`—monitoring those parent processes closes blind spots across non-SMB lateral movement channels.
3. **Full Kill-Chain Coverage (Guides 01–10):** Across all ten guides, the lab now detects initial reconnaissance, brute-force/password spraying, payload staging, persistence, C2 beaconing, DNS tunneling, credential dumping, and lateral movement—paired with automated Active Response containment.
