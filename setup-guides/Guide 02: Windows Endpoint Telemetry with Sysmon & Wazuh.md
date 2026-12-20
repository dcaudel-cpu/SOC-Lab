# Guide 02: Windows Endpoint Telemetry with Sysmon & Wazuh

This guide documents deploying **Microsoft Sysmon** on the isolated Windows Server 2025 Domain Controller (`Win-DC01` / `Company.local`), forwarding the `Microsoft-Windows-Sysmon/Operational` event channel to the **Wazuh Manager** on Kali Linux (`192.168.56.101`), and elevating Sysmon telemetry into actionable SIEM alerts via custom detection rules.

## 🎯 Objectives
* **Stage and transfer Sysmon binaries and the SwiftOnSecurity configuration schema** to an isolated Windows endpoint (`192.168.56.10`) without direct external internet exposure.
* **Configure the Windows Wazuh Agent (`ossec.conf`)** to ingest Sysmon `eventchannel` logs.
* **Write a custom Wazuh rule (`local_rules.xml`)** to elevate baseline Level 0 Sysmon process creation events into visible dashboard alerts.
* **Document troubleshooting steps** for architecture mismatches (`Sysmon64.exe` vs. `Sysmon.exe`), stale ETW registry keys, and post-snapshot agent key conflicts.

---

## 🛠️ Step 1: Stage Sysmon & Configuration Files on Kali

Because `Win-DC01` resides on an isolated VirtualBox Host-Only network (`192.168.56.0/24`), installation files are staged on the Kali Linux server while temporary NAT is enabled, then served locally over HTTP:

1. **Enable temporary NAT on Kali (if needed for internet downloads):**
   ```bash
   sudo nmcli con mod "Wired connection 1" ipv4.method auto ipv4.addresses ""
   sudo nmcli con up "Wired connection 1"
   ```

2. **Download the official Sysinternals binary (`Sysmon64.exe` for 64-bit Windows Server 2025) and the community baseline XML ruleset from [SwiftOnSecurity/sysmon-config](https://github.com "SwiftOnSecurity sysmon-config GitHub repository"):**
   ```bash
   mkdir -p ~/sysmon && cd ~/sysmon
   curl -fL -A "Mozilla/5.0" -o Sysmon64.exe https://sysinternals.com
   curl -fL -o sysmonconfig-export.xml https://githubusercontent.com
   ls -lh ~/sysmon
   ```
   *(Note: If deploying on a 32-bit x86 Windows guest, download `https://sysinternals.com` instead.)*

3. **Switch Kali back to Host-Only isolation & restore static IP (`192.168.56.101`):**
   * In VirtualBox, switch **Adapter 1** back to **Host-Only Adapter**, then run:
     ```bash
     sudo nmcli con mod "Wired connection 1" ipv4.addresses 192.168.56.101/24 ipv4.method manual
     sudo nmcli con up "Wired connection 1"
     ip -br a
     ```

4. **Start a temporary Python HTTP server on port `8000` over the isolated network interface:**
   ```bash
   cd ~/sysmon
   python3 -m http.server 8000
   ```

> <img width="1583" height="1086" alt="Staged Sysmon Files and HTTP Server on Kali" src="https://github.com/user-attachments/assets/5d72fb6e-c95c-4534-b359-92ab3166f96e" />

---

## 💻 Step 2: Install Sysmon on `Win-DC01`

1. **Pull the staged files from Kali (`192.168.56.101`) and install Sysmon:** Open **PowerShell as Administrator** on `Win-DC01` and run:
   ```powershell
   New-Item -ItemType Directory -Path "C:\SysmonSetup" -Force
   Invoke-WebRequest -Uri "http://192.168.56" -OutFile "C:\SysmonSetup\Sysmon64.exe"
   Invoke-WebRequest -Uri "http://192.168.56" -OutFile "C:\SysmonSetup\sysmonconfig.xml"

   cd C:\SysmonSetup
   .\Sysmon64.exe -accepteula -i sysmonconfig.xml
   ```

2. **Verify that the Sysmon service initialized cleanly:**
   ```powershell
   Get-Service Sysmon64
   ```
   *(Note: Use `Get-Service Sysmon` if you installed the 32-bit `Sysmon.exe` binary.)*

> <img width="1494" height="816" alt="Sysmon64 Installation and Service Verification" src="https://github.com/user-attachments/assets/9f465f48-4f95-495f-bb26-d1a036e40174" />

---

## 🔗 Step 3: Forward Sysmon Logs to the Wazuh Agent

1. **Open the Windows Wazuh Agent configuration file (`ossec.conf`)** in PowerShell as Administrator:
   ```powershell
   notepad "C:\Program Files (x86)\ossec-agent\ossec.conf"
   ```

2. **Add the Sysmon event channel** inside the `<ossec_config>` block—directly below the standard `Application`, `Security`, and `System` `<localfile>` entries:
   ```xml
   <localfile>
     <location>Microsoft-Windows-Sysmon/Operational</location>
     <log_format>eventchannel</log_format>
   </localfile>
   ```

3. **Save the file and restart the Wazuh Agent service:**
   ```powershell
   Restart-Service WazuhSvc
   ```

4. **Confirm in `ossec.log` that the agent hooked into the Sysmon channel:**
   ```powershell
   Select-String -Path "C:\Program Files (x86)\ossec-agent\ossec.log" -Pattern "Sysmon"
   ```
   *(Expected output: `INFO: (1951): Analyzing event log: 'Microsoft-Windows-Sysmon/Operational'.`)*

> <img width="1456" height="719" alt="Wazuh Agent Analyzing Sysmon Operational Channel" src="https://github.com/user-attachments/assets/771a926d-0d46-4be2-ae24-541f31392a60" />

---

## 🚨 Step 4: Elevate Sysmon Alerts on the Wazuh Manager

By default, Wazuh evaluates routine Sysmon telemetry at **Level 0** (below the default Level 3 dashboard alert threshold). To surface Sysmon Process Creation events (`sysmon_event1`) for threat hunting and rule tuning, add a custom rule on the Kali Wazuh Manager:

1. **Open `/var/ossec/etc/rules/local_rules.xml` on Kali:**
   ```bash
   sudo nano /var/ossec/etc/rules/local_rules.xml
   ```

2. **Add Rule `100100` inside the `<group name="local,syslog,sshd,">` block:**
   ```xml
   <rule id="100100" level="5">
     <if_group>sysmon_event1</if_group>
     <description>Sysmon - Process Creation: $(win.eventdata.image)</description>
     <group>sysmon,sysmon_process_creation,</group>
   </rule>
   ```

3. **Validate rule syntax and restart `wazuh-manager`:**
   ```bash
   sudo /var/ossec/bin/wazuh-analysisd -t
   sudo systemctl restart wazuh-manager
   ```

4. **Verify Sysmon alerts in the Wazuh Dashboard:** Open **Threat Hunting** (or **Security Events**) in the Wazuh web interface (`https://192.168.56.101`) and filter by `rule.id: 100100` to confirm process creation telemetry from `Win-DC01` is populating.

> <img width="1705" height="761" alt="Sysmon Process Creation Alerts in Wazuh Dashboard" src="https://github.com/user-attachments/assets/45ea44e9-171e-4393-957f-9121de8f504d" />

---

## 🔧 Troubleshooting & Lessons Learned

* **Architecture Mismatch (`Sysmon64.exe` vs. `Sysmon.exe`):** Attempting to run `Sysmon64.exe` on a 32-bit (`x86`) Windows guest returns *"The specified executable is not a valid application for this OS platform."* Checking `[Environment]::Is64BitOperatingSystem` confirms system architecture—use `Sysmon64.exe` for 64-bit Windows Server 2025 (`Win-DC01`) and `Sysmon.exe` for 32-bit guests.
* **Stale Sysmon Driver & ETW Channel Lock (`wevtutil.exe im failed exit 4201`):** Reinstalling Sysmon over a previous installation can fail if `SysmonDrv` is still loaded or leftover WINEVT registry keys remain. Uninstalling with `.\Sysmon64.exe -u force`, rebooting, deleting the stale `Microsoft-Windows-Sysmon/Operational` channel and publisher (`{5770385f-c22a-43e0-bf4c-06f5698ffbd9}`) registry keys under `HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\`, and restarting `EventLog` resolves the conflict.
* **Post-Snapshot Agent Key Desynchronization (`Duplicate agent name`):** Rolling back a VM snapshot created prior to agent registration leaves the endpoint without a valid `client.keys` entry, causing the manager to reject enrollment with `ERROR: Duplicate agent name: Win-DC01`. Resolve this by removing the stale agent ID on the manager (`sudo /var/ossec/bin/manage_agents -r <ID>`), restarting `wazuh-manager`, and restarting `WazuhSvc` on Windows to trigger clean re-enrollment.
* **Dashboard Alert Thresholds:** Even when `ossec.log` confirms `Analyzing event log: 'Microsoft-Windows-Sysmon/Operational'`, routine events will not appear in the Threat Hunting dashboard until elevated to Level 3+ via `local_rules.xml` (`Rule 100100`) or triggered by higher-severity rules (such as encoded PowerShell execution).

