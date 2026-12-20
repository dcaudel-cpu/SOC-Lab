# Guide 03: File Integrity Monitoring (FIM), Alert Tuning & CIS Baseline

This guide documents tuning noisy Windows background processes out of custom Sysmon rules in **Wazuh**, configuring real-time **File Integrity Monitoring (FIM)** on `Win-DC01` (`Company.local`), and reviewing **Security Configuration Assessment (SCA)** CIS Benchmark checks to establish a documented hardening baseline.

## 🎯 Objectives
* **Suppress benign Windows background executables** from triggering false positives under base Sysmon Rule `100100` in `local_rules.xml`.
* **Enable real-time File Integrity Monitoring (`syscheck`)** on sensitive system folders and Windows startup registry keys.
* **Review CIS Microsoft Windows Server 2025 Benchmark findings** in the Wazuh SCA module and validate FIM alerting (`Rule 554`).

---

## 🛠️ Step 1: Tune Noisy Processes in `local_rules.xml`

Once Sysmon Event ID 1 (Process Creation) is routed into Wazuh, routine Windows services generate high alert volume. Adding child suppression rules with `level="0"` silences known benign activity while preserving alerts for anomalous execution:

1. **Open `local_rules.xml` on the Wazuh Manager (`kali`):**
   ```bash
   sudo nano /var/ossec/etc/rules/local_rules.xml
   ```

2. **Add the child suppression rules (`100101` and `100102`) in their own `<group>` block**—after the closing `</group>` tag of `Rule 100100`:
   ```xml
   <group name="local,syslog,sshd,">
     <rule id="100100" level="5">
       <if_group>sysmon_event1</if_group>
       <description>Sysmon - Process Creation: $(win.eventdata.image)</description>
       <group>sysmon,sysmon_process_creation,</group>
     </rule>
   </group>

   <group name="sysmon,tuning,">
     <!-- Suppress routine Windows background executables -->
     <rule id="100101" level="0">
       <if_sid>100100</if_sid>
       <field name="win.eventdata.image" type="pcre2">(?i)C:\\Windows\\System32\\(svchost|taskhostw|conhost|backgroundTaskHost)\.exe$</field>
       <description>Sysmon - Suppress routine Windows background processes</description>
     </rule>

     <!-- Suppress Windows Defender signature updates -->
     <rule id="100102" level="0">
       <if_sid>100100</if_sid>
       <field name="win.eventdata.image" type="pcre2">(?i)C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\.*\\MpCmdRun\.exe$</field>
       <description>Sysmon - Suppress Windows Defender update utility</description>
     </rule>
   </group>
   ```

3. **Validate rule syntax and restart `wazuh-manager`:**
   ```bash
   sudo /var/ossec/bin/wazuh-analysisd -t
   sudo systemctl restart wazuh-manager
   ```

---

## 📂 Step 2: Configure Real-Time File Integrity Monitoring (FIM)

Wazuh's `syscheck` module detects unauthorized file drops, `hosts` file tampering, and registry persistence mechanisms on `Win-DC01`:

1. **Open the Windows Wazuh Agent configuration file (`ossec.conf`)** in PowerShell as Administrator:
   ```powershell
   notepad "C:\Program Files (x86)\ossec-agent\ossec.conf"
   ```

2. **Locate the existing `<syscheck>` block** and configure real-time directory and startup registry monitoring:
   ```xml
   <syscheck>
     <disabled>no</disabled>
     <frequency>43200</frequency>
     <scan_on_start>yes</scan_on_start>

     <!-- Monitor critical system directories in real time -->
     <directories check_all="yes" realtime="yes" report_changes="yes">C:\Windows\System32\drivers\etc</directories>
     <directories check_all="yes" realtime="yes">C:\Windows\System32\WindowsPowerShell\v1.0</directories>
     <directories check_all="yes" realtime="yes">C:\Users\Administrator\Desktop</directories>

     <!-- Monitor Windows Run/RunOnce persistence keys -->
     <windows_registry>HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run</windows_registry>
     <windows_registry>HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnce</windows_registry>
   </syscheck>
   ```

3. **Restart the Wazuh Agent service on `Win-DC01`:**
   ```powershell
   Restart-Service -Name WazuhSvc
   ```

4. **Verify real-time FIM alerting:** Create a test file on the Desktop in PowerShell and confirm a **Rule `554`** (*File added to the system*) alert appears under **File Integrity Monitoring** in the Wazuh Dashboard:
   ```powershell
   New-Item -Path "C:\Users\Administrator\Desktop\fim-test.txt" -ItemType File -Value "Wazuh FIM Test"
   ```

<img width="1699" height="759" alt="Screenshot 2026-12-19 214945" src="https://github.com/user-attachments/assets/312f7940-6ccf-44f2-a16b-0399baa23cf3" />


---

## 📋 Step 3: Review Security Configuration Assessment (SCA) Baselines

1. **Navigate to SCA in the Wazuh Dashboard:** Go to **Configuration Assessment** (or **Modules > Security Configuration Assessment**) and select the `Win-DC01` agent.
2. **Inspect the CIS Benchmark policy:** Review failed checks under the **CIS Microsoft Windows Server 2025 Benchmark** (**27% baseline score** — 109 passed, 289 failed) to identify high-priority identity and network misconfigurations (such as password history, minimum password length, SMBv1 status, and account lockout thresholds) for remediation in Guide 05.

<img width="1689" height="816" alt="image" src="https://github.com/user-attachments/assets/4bf17fa2-896f-4e34-9994-2b6347693014" />


---

## 🔧 Troubleshooting & Lessons Learned

* **XML Validation Errors (`XMLERR: End of file and some elements were not closed`):** Never nest a new `<group>` block inside an existing `<group>` tag in `local_rules.xml`, and ensure `Rule 100100` remains defined above `100101`/`100102` so `<if_sid>100100</if_sid>` resolves cleanly. Always run `sudo /var/ossec/bin/wazuh-analysisd -t` before restarting `wazuh-manager`.
* **PCRE2 Regex Escaping:** Escape literal backslashes in Windows paths (`\\`), but do not escape the end-of-line anchor (`\$` rather than `\$`), or child suppression rules will fail to match `.exe` processes.
* **FIM Alerts Delayed:** Standard periodic `syscheck` scans run every 12 hours (`43200` seconds). Ensure `realtime="yes"` is explicitly set on directories where immediate alerting is required, and avoid creating duplicate `<syscheck>` blocks in `ossec.conf`.






