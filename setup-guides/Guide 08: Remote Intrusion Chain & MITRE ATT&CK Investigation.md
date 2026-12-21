# Guide 08: Remote Intrusion Chain & MITRE ATT&CK Investigation

**Date:** December 20, 2026  
**Attacker & SIEM Host:** Kali Linux (`192.168.56.101`)  
**Target Domain Controller:** `Win-DC01` / `DC-COMPANY` (`Company.local` – `192.168.56.10`)  
**MITRE ATT&CK Chain:** `T1021.002` (SMB/Admin Shares) → `T1087.002` / `T1069.002` (Domain Discovery) → `T1070.001` (Clear Windows Event Logs)

---

## 🎯 Objective

Execute a realistic **multi-stage remote intrusion chain** directly from Kali Linux against `Win-DC01`, tune out benign `svchost.exe` (`Rule 61618`) false positives observed in the MITRE ATT&CK matrix, and perform a **SOC analyst timeline investigation** separating attacker telemetry (`192.168.56.101`) from normal Windows background noise.

---

## 🛠️ Phase 1: Baseline Noise Tuning & Custom Chain Rules (`Kali`)

Before launching the intrusion chain, we suppress benign `C:\Windows\System32\svchost.exe` (`Rule 61618`) background noise and add custom high-signal rules to catch **remote service execution (`PsExec`)** and **domain reconnaissance bursts**.

1. **Append `Rule 100105` (tuning) and `Rules 100204`–`100205` (detection) to `/var/ossec/etc/rules/local_rules.xml` on Kali:**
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
     <!-- Detect Remote PsExec / Service Binary Execution (services.exe spawning cmd/powershell) -->
     <rule id="100204" level="13">
       <if_group>sysmon_event1</if_group>
       <field name="win.eventdata.parentImage" type="pcre2">(?i)\\services\.exe$</field>
       <field name="win.eventdata.image" type="pcre2">(?i)\\(cmd|powershell)\.exe$</field>
       <mitre>
         <id>T1021.002</id>
         <id>T1569.002</id>
       </mitre>
       <description>Lateral Movement: Remote Service Execution Detected (services.exe spawned $(win.eventdata.image))</description>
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

2. **Validate XML syntax and restart `wazuh-manager`:**
   ```bash
   sudo /var/ossec/bin/wazuh-analysisd -t
   sudo systemctl restart wazuh-manager
   ```

---

## 💻 Phase 2: Execute Remote Intrusion Chain from Kali Linux

Using compromised Domain Administrator credentials, simulate an adversary moving laterally onto `Win-DC01`, enumerating privileged domain groups, and attempting to cover their tracks by clearing the Windows Application event log.

1. **Stage 1 — Lateral Movement via Remote Service Execution (`T1021.002` / `T1569.002`):**
   *(Replace `AdminPasswordHere` with your `Administrator` password on `Win-DC01`.)*
   ```bash
   impacket-psexec Company.local/Administrator:'AdminPasswordHere'@192.168.56.10
   ```
   * **Expected Result:** Impacket uploads a temporary service binary to `ADMIN$`, starts a remote service via `services.exe`, and drops you into an interactive `NT AUTHORITY\SYSTEM` shell on `Win-DC01`.

2. **Stage 2 — Active Directory Discovery Inside the Remote Shell (`T1087.002` / `T1069.002`):**
   Run these three discovery commands inside your remote `C:\Windows\system32>` PsExec prompt:
   ```cmd
   whoami /all
   net group "Domain Admins" /domain
   nltest /domain_trusts
   ```

3. **Stage 3 — Defense Evasion via Event Log Clearing (`T1070.001`):**
   Clear the **Application** log (leaving Security and Sysmon intact so our SIEM telemetry still ships) and exit the remote shell:
   ```cmd
   wevtutil cl Application
   exit
   ```

<img width="1370" height="785" alt="image" src="https://github.com/user-attachments/assets/abef2304-2b9f-4427-b305-8f226c803ef9" />


---

## 🔍 Phase 3: SOC Timeline & MITRE ATT&CK Investigation

Now pivot to the Wazuh Dashboard to reconstruct the entire attack chain from start to finish and separate attacker activity from background Windows noise.

1. **Inspect the Intrusion Chain in Threat Hunting:**
   * Navigate to **Explore > Threat Hunting** (`Win-DC01`) and filter for:
     ```text
     rule.id:(100204 OR 100205 OR 60122) OR data.win.eventdata.commandLine:*wevtutil*
     ```
   * Walk through the chronological timeline:
     1. **`Rule 100204` (`T1021.002` / `T1569.002`):** `services.exe` spawning `cmd.exe` from the PsExec service.
     2. **`Rule 100205` (`T1087.002` / `T1069.002`):** Burst execution of `whoami.exe`, `net.exe`, and `nltest.exe`.
     3. **Log Tampering (`T1070.001`):** `wevtutil.exe cl Application` captured in Sysmon Event ID 1.

   <img width="1896" height="598" alt="image" src="https://github.com/user-attachments/assets/676654e8-753a-4f33-8803-cbd0e4f7e4bb" />


2. **Verify Mapping in the Wazuh MITRE ATT&CK Dashboard:**
   * Navigate to **Threat Intelligence > MITRE ATT&CK** (or **Modules > MITRE ATT&CK**), select **`Win-DC01`**, and inspect the **Events** tab.
   * Confirm that your custom detections populate across **Lateral Movement (`T1021.002`)**, **Execution (`T1569.002`)**, **Discovery (`T1087.002` / `T1069.002`)**, and **Defense Evasion (`T1070.001`)**—without the noisy `Rule 61618` (`svchost.exe`) false positives.

  <img width="1908" height="823" alt="image" src="https://github.com/user-attachments/assets/773e4490-6999-4e29-bd29-ea42b9995c68" />
 

---

## 🧹 Phase 4: Post-Test Verification & Hygiene

1. **Verify PsExec Service Cleanup on `Win-DC01` (PowerShell as Administrator):**
   `impacket-psexec` automatically removes its service binary on `exit`, which you can confirm with:
   ```powershell
   Get-ChildItem -Path "C:\Windows\*.exe" | Where-Object { $_.CreationTime -gt (Get-Date).AddHours(-1) }
   ```
   *(Expected result: empty output, confirming no leftover remote execution binaries remain on disk.)*

---

## 📝 Key Lessons Learned

1. **Parent-Child Process Chains Reveal Remote Execution:** Even when an attacker uses valid Administrator credentials, `services.exe` spawning `cmd.exe` (`Rule 100204`) is a high-confidence indicator of PsExec-style lateral movement.
2. **Correlating Multi-Tactic Telemetry:** Tracing a single intrusion across **Lateral Movement → Discovery → Defense Evasion** in the MITRE ATT&CK matrix shows how individual low-to-medium events combine into a clear incident story.
3. **Why Attackers Clear Logs—And How Sysmon Catches Them:** Clearing the Windows `Application` log (`wevtutil cl Application`) erases local application traces, but Sysmon Event ID 1 records the `wevtutil.exe` process creation immediately before the log is wiped.
