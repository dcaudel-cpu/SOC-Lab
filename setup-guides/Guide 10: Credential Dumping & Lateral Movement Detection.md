# Guide 10: Credential Dumping & Lateral Movement Detection

**Date:** December 21, 2026  
**Attacker & SIEM Host:** Kali Linux (`192.168.56.101`)  
**Target Domain Controller:** `Win-DC01` / `DC-COMPANY` (`Company.local` – `192.168.56.10`)  
**MITRE ATT&CK Coverage:** `T1003.001` (OS Credential Dumping: LSASS Memory), `T1021.002` (Remote Services: SMB / Windows Admin Shares), `T1569.002` (System Services: Service Execution)

---

## 🎯 Objective

Extend detection engineering to **post-exploitation credential harvesting and lateral movement**. We verify Sysmon process access (`Event ID 10`) logging on `Win-DC01`, engineer custom Wazuh rules (`Rules 100208`–`100209`) to detect unauthorized memory reads against `lsass.exe` (`comsvcs.dll` MiniDump) and remote `Impacket` / `PsExec`-style SMB service execution, simulate both techniques safely in the isolated lab, and validate the alerts in Wazuh Threat Hunting.

---

## 🛠️ Phase 1: Verify Sysmon Telemetry & Engineer Detection Rules

1. **Verify Sysmon `ProcessAccess` (`Event ID 10`) Logging on `Win-DC01` (PowerShell as Administrator):**
   ```powershell
   sysmon64.exe -c | Select-String "ProcessAccess"
   ```
   *Confirm `ProcessAccess` appears in your active Sysmon rule configuration.*

2. **Check Existing Custom Rule IDs on Kali:**
   ```bash
   grep -nE 'id="(100208|100209)"' /var/ossec/etc/rules/local_rules.xml
   ```

3. **Append `Rule 100208` and `Rule 100209` to `/var/ossec/etc/rules/local_rules.xml` on Kali:**
   *(Note: In Wazuh's default Sysmon ruleset `0595-win-sysmon_rules.xml`, Sysmon Event ID 10 maps to parent SID `61612` (`sysmon_event_10`) and Event ID 1 maps to parent SID `61603` (`sysmon_event1`).)*
   ```bash
   sudo tee -a /var/ossec/etc/rules/local_rules.xml << 'EOF'

   <group name="active_directory,credential_access,lateral_movement,">
     <!-- Detect Suspicious LSASS Memory Access / Credential Dumping (Sysmon Event ID 10) -->
     <rule id="100208" level="12">
       <if_sid>61612</if_sid>
       <field name="win.eventdata.targetImage" type="pcre2">(?i)\\lsass\.exe$</field>
       <field name="win.eventdata.sourceImage" negate="yes" type="pcre2">(?i)\\(MsMpEng|csrss|wininit|services|lsass|svchost|Taskmgr|sysmon64)\.exe$</field>
       <mitre>
         <id>T1003.001</id>
       </mitre>
       <description>Credential Access: Suspicious LSASS Memory Access by $(win.eventdata.sourceImage) (GrantedAccess: $(win.eventdata.grantedAccess))</description>
     </rule>

     <!-- Detect Remote Lateral Movement via SMB Service Execution / Impacket / PsExec (Sysmon Event ID 1) -->
     <rule id="100209" level="12">
       <if_sid>61603</if_sid>
       <field name="win.eventdata.parentImage" type="pcre2">(?i)\\services\.exe$</field>
       <field name="win.eventdata.commandLine" type="pcre2">(?i)(cmd\.exe\s+/Q\s+/c|powershell.*-enc|PSEXESVC|__output)</field>
       <mitre>
         <id>T1021.002</id>
         <id>T1569.002</id>
       </mitre>
       <description>Lateral Movement: Remote Service Execution Detected via $(win.eventdata.commandLine)</description>
     </rule>
   </group>
   EOF
   ```

4. **Validate XML syntax and restart `wazuh-manager`:**
   ```bash
   sudo /var/ossec/bin/wazuh-analysisd -t && sudo systemctl restart wazuh-manager
   ```

---

## 📡 Phase 2: Simulate LSASS Credential Dumping & Remote Lateral Movement

1. **Simulate Living-off-the-Land LSASS Memory Dump on `Win-DC01` (PowerShell as Administrator):**
   * Use Windows' built-in `rundll32.exe` + `comsvcs.dll` (`MiniDump`) technique against the `lsass.exe` PID to trigger Sysmon `Event ID 10` (`Rule 100208`):
   ```powershell
   $lsassPid = (Get-Process lsass).Id
   $dumpPath = "C:\Windows\Temp\lsass_test.dmp"
   rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump $lsassPid $dumpPath full
   Start-Sleep -Seconds 2
   Remove-Item -Path $dumpPath -Force -ErrorAction SilentlyContinue
   ```
   *(Note: Windows Defender or Credential Guard may block the `.dmp` file write—that is expected, and Sysmon still captures the `OpenProcess` access attempt on `lsass.exe`.)*

2. **Simulate Remote Lateral Movement from `Kali` (`192.168.56.101`) using Impacket `smbexec.py` / `psexec.py`:**
   * Authenticate as the domain administrator (`Company.local/Administrator`) against `Win-DC01` (`192.168.56.10`) to execute a remote reconnaissance command (`whoami`) via Windows Service Control Manager (`services.exe`):
   ```bash
   impacket-smbexec 'Company.local/Administrator@192.168.56.10' -c 'whoami'
   ```
   *(If `impacket-smbexec` is prompted for a password, enter your lab `Administrator` password; alternatively, `impacket-psexec 'Company.local/Administrator@192.168.56.10' cmd.exe /c whoami` triggers the same `services.exe` execution chain.)*

 <img width="1711" height="429" alt="image" src="https://github.com/user-attachments/assets/319d3530-3ca6-4572-bb46-ffef56155aa0" />


---

## 🔍 Phase 3: Credential Access & Lateral Movement Validation in Wazuh

1. **Inspect Alerts in Wazuh Threat Hunting:**
   * Navigate to **Explore > Threat Hunting** (`Win-DC01` → **Events** tab) and filter for:
     ```text
     rule.id:(100208 OR 100209)
     ```
   * Expand one **`Rule 100208`** alert and one **`Rule 100209`** alert to verify the forensic telemetry:
     * **`Rule 100208` (`Sysmon Event ID 10`):** Shows `win.eventdata.sourceImage` (`rundll32.exe`), `win.eventdata.targetImage` (`lsass.exe`), and the hex `win.eventdata.grantedAccess` bitmask (`0x1fffff` or `0x1010`).
     * **`Rule 100209` (`Sysmon Event ID 1`):** Shows `win.eventdata.parentImage` (`services.exe`) spawning `cmd.exe /Q /c ...` (`Impacket` signature) under `NT AUTHORITY\SYSTEM`.

   <img width="1702" height="936" alt="image" src="https://github.com/user-attachments/assets/d3b67967-8219-4ec6-8d7b-42ec841163d0" />


2. **Clean Up Lab Artifacts:**
   * Confirm `C:\Windows\Temp\lsass_test.dmp` was removed on `Win-DC01`:
     ```powershell
     Test-Path "C:\Windows\Temp\lsass_test.dmp"
     ```

---

## 📝 Key Lessons Learned

1. **Detecting Living-off-the-Land Credential Dumps (`Sysmon Event ID 10`):** Attackers rarely drop raw `mimikatz.exe` binaries onto hardened Domain Controllers; monitoring `ProcessAccess` events targeting `lsass.exe` from non-system binaries (`rundll32.exe`, `powershell.exe`) catches `comsvcs.dll` and custom dumpers regardless of file hash.
2. **Spotting Lateral Movement via Parent-Child Process Trees (`Sysmon Event ID 1`):** Tools like `PsExec` and `Impacket` (`smbexec.py` / `atexec.py`) rely on the Windows Service Control Manager (`services.exe`) to execute payloads remotely—flagging `services.exe` spawning `cmd.exe /Q /c` or encoded PowerShell provides high-confidence detection across SMB lateral movement.
3. **Full Kill-Chain Coverage (Guides 01–10):** Across all ten guides, the lab now detects initial reconnaissance, brute-force/password spraying, payload staging, persistence, C2 beaconing, DNS tunneling, credential dumping, and lateral movement—paired with automated Active Response containment.
