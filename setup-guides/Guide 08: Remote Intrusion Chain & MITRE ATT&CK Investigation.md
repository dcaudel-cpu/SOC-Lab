# Guide 08: Remote Intrusion Chain & MITRE ATT&CK Investigation

**Date:** December 20, 2026  
**Attacker & SIEM Host:** Kali Linux (`192.168.56.101`)  
**Target Domain Controller:** `Win-DC01` / `DC-COMPANY` (`Company.local` – `192.168.56.10`)  
**Compromised Privileged Account:** `svc_admin` (Dedicated Lab Domain Admin)  
**MITRE ATT&CK Chain:** `T1550.002` / `T1078` (Remote NTLM Logon & Lateral Movement) → `T1087.002` / `T1069.002` (Domain Discovery) → `T1070` (Clear Windows Event Logs)

---

## 🎯 Objective

Execute a realistic **multi-stage remote intrusion chain** directly from Kali Linux against `Win-DC01` using a dedicated Domain Admin account (`svc_admin`), tune out benign `svchost.exe` (`Rule 61618`) false positives, add custom detection rules in `local_rules.xml` to catch Active Directory reconnaissance bursts, and perform a **SOC timeline and MITRE ATT&CK investigation** separating attacker telemetry (`192.168.56.101`) from normal Windows background noise.

---

## 🛠️ Phase 1: Baseline Noise Tuning & Custom Chain Rules (`Win-DC01` & `Kali`)

Before launching the intrusion chain, we provision a dedicated test Domain Admin (`svc_admin`) to avoid risking the built-in `Administrator` account, suppress benign `C:\Windows\System32\svchost.exe` (`Rule 61618`) noise, and add custom high-signal detection rules.

1. **Provision a Dedicated Test Domain Admin (`svc_admin`) on `Win-DC01` (PowerShell as Administrator):**
   ```powershell
   New-ADUser -Name "Service Admin" -SamAccountName "svc_admin" -UserPrincipalName "svc_admin@Company.local" `
     -AccountPassword (ConvertTo-SecureString "NetOpsLab2026!@#" -AsPlainText -Force) -Enabled $true -PasswordNeverExpires $true
   Add-ADGroupMember -Identity "Domain Admins" -Members "svc_admin"
   ```

2. **Append `Rule 100105` (tuning) and `Rules 100204`–`100205` (detection) to `/var/ossec/etc/rules/local_rules.xml` on Kali:**
   ```bash
   sudo tee -a /var/ossec/etc/rules/local_rules.xml << 'EOF'

   <group name="sysmon,tuning,">
     <!-- Suppress legitimate Windows Service Host execution from System32 -->
     <rule id="100105" level="0">
       <if_sid>61618</if_sid>
       <field name="win.eventdata.image" type="pcre2">(?i)^C:\\Windows\\System32\\svchost\.exe$</field>
       <description>Sysmon - Suppress legitimate C:\Windows\System32\svchost.exe activity</description>
     </rule>
   </group>

   <group name="active_directory,intrusion_chain,">
     <!-- Detect Remote Service / WMI Binary Execution -->
     <rule id="100204" level="13">
       <if_group>sysmon_event1</if_group>
       <field name="win.eventdata.parentImage" type="pcre2">(?i)\\(services|WmiPrvSE|svchost)\.exe$</field>
       <field name="win.eventdata.image" type="pcre2">(?i)\\(cmd|powershell)\.exe$</field>
       <mitre>
         <id>T1021.002</id>
         <id>T1569.002</id>
       </mitre>
       <description>Lateral Movement: Remote Service Execution Detected ($(win.eventdata.parentImage) spawned $(win.eventdata.image))</description>
     </rule>

     <!-- Detect Domain Enumeration Commands (net.exe / nltest.exe / whoami.exe) -->
     <rule id="100205" level="10">
       <if_group>sysmon_event1</if_group>
       <field name="win.eventdata.image" type="pcre2">(?i)\\(net|net1|nltest|whoami)\.exe$</field>
       <field name="win.eventdata.commandLine" type="pcre2">(?i)(domain|admins|trusts|/all)</field>
       <mitre>
         <id>T1087.002</id>
         <id>T1069.002</id>
       </mitre>
       <description>Discovery: Active Directory Enumeration Executed ($(win.eventdata.commandLine))</description>
     </rule>
   </group>
   EOF
   ```

3. **Validate XML syntax and restart `wazuh-manager`:**
   ```bash
   sudo /var/ossec/bin/wazuh-analysisd -t
   sudo systemctl restart wazuh-manager
   ```

---

## 💻 Phase 2: Execute Remote Intrusion Chain from Kali Linux

Using `svc_admin`, we tested multiple remote execution vectors against `Win-DC01` before executing our discovery and log-tampering payload over port `445`:

1. **Attempt 1 (`impacket-psexec`):** Uploaded a temporary service binary (`CnamEtDA.exe`) to `ADMIN$`, which **Windows Defender immediately quarantined** in real time (`Error performing the uninstallation`).
2. **Attempt 2 (`impacket-wmiexec`):** Negotiated SMBv3.0 (`[*] SMBv3.0 dialect used`), but Windows Server 2025's host firewall blocked the inbound DCOM/RPC high port required for an interactive shell.
3. **Attempt 3 (`netexec smb -x` — Non-Interactive WMI Execution):** Pivoted to `netexec` over port `445` (`(Pwn3d!)` / `Executed command via wmiexec`), executing Active Directory discovery and clearing the Windows `Application` event log without dropping an executable onto disk:
   ```bash
   netexec smb 192.168.56.10 -u svc_admin -p 'NetOpsLab2026!@#' -x 'whoami & net group "Domain Admins" /domain & nltest /domain_trusts & wevtutil cl Application'
   ```

<img width="1370" height="785" alt="image" src="https://github.com/user-attachments/assets/abef2304-2b9f-4427-b305-8f226c803ef9" />

---

## 🔍 Phase 3: SOC Timeline & MITRE ATT&CK Investigation

Now pivot to the Wazuh Dashboard to reconstruct the entire attack chain from start to finish and separate attacker activity from background Windows noise.

1. **Inspect the Intrusion Chain in Threat Hunting:**
   * Navigate to **Explore > Threat Hunting** (`Win-DC01`) and walk through the chronological sequence (`21:25:57` – `21:26:03`):
     1. **Remote Lateral Logon (`Rule 92652`, Level 6 & `Rule 67028`, Level 3):** `Successful Remote Logon Detected - User:\svc_admin - NTLM authentication, possible pass-the-hash attack` and `Special privileges assigned to new logon`.
     2. **Domain Discovery Burst (`Rule 100205`, Level 10 & `Rule 100100`, Level 5):** Sysmon Event ID 1 captured `whoami.exe`, `net group "Domain Admins" /domain`, `net1 group "Domain Admins" /domain`, and `nltest /domain_trusts`.
     3. **Defense Evasion — Log Clearing (`Rule 63104`, Level 5 & `Rule 100100`, Level 5):** Captured both `A Windows log file was cleared` and the underlying `wevtutil.exe` process creation.

   <img width="1896" height="598" alt="image" src="https://github.com/user-attachments/assets/676654e8-753a-4f33-8803-cbd0e4f7e4bb" />

2. **Verify Mapping in the Wazuh MITRE ATT&CK Dashboard:**
   * Navigate to **MITRE ATT&CK > Events** (`Win-DC01`) and filter out low-level baseline logon noise (`17 hits`), cleanly isolating the multi-tactic intrusion chain across **Lateral Movement (`T1550.002` / `T1078.002` – `Rule 92652`)**, **Discovery (`T1087.002` / `T1069.002` – `Rule 100205`)**, and **Defense Evasion (`T1070` – `Rule 63104`)**.

  <img width="1908" height="823" alt="image" src="https://github.com/user-attachments/assets/773e4490-6999-4e29-bd29-ea42b9995c68" />

---

## 🧹 Phase 4: Post-Test Verification & Hygiene

1. **Remove `svc_admin` & Verify Zero Leftover Binaries on `Win-DC01` (PowerShell as Administrator):**
   ```powershell
   Remove-ADUser -Identity "svc_admin" -Confirm:$false
   Get-ChildItem -Path "C:\Windows\*.exe" | Where-Object { $_.CreationTime -gt (Get-Date).AddHours(-1) }
   ```
   *(Expected result: empty output, confirming Windows Defender and Impacket's cleanup left zero remote execution binaries on disk.)*

---

## 📝 Key Lessons Learned

1. **Defense-in-Depth Forces Adversary Pivots:** Windows Defender quarantined `impacket-psexec`'s service binary on disk, and Windows Server 2025's host firewall blocked interactive DCOM ports—forcing a pivot to `netexec` over port `445`, which was still caught by NTLM remote logon (`Rule 92652`) and Sysmon command-line rules (`Rule 100205`).
2. **Sysmon Preserves Evidence Before Log Tampering:** Even though `wevtutil cl Application` cleared the local Application log (`Rule 63104`), Sysmon Event ID 1 recorded the exact `wevtutil.exe` command execution and shipped it to Wazuh before the log was wiped.
3. **Separating Signal from Baseline Noise in MITRE ATT&CK:** Routine Windows logons generate continuous background volume; filtering by custom detection rules (`100205`) and high-signal logon rules (`92652`) quickly isolates real adversary activity across multiple ATT&CK tactics.
