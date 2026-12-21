# Guide 06: Automated Threat Containment with Wazuh Active Response

**Date:** December 20, 2026  
**SIEM Manager & Attacker Host:** Kali Linux (`192.168.56.101`)  
**Target Domain Controller:** `Win-DC01` / `DC-COMPANY` (`Company.local` – `192.168.56.10`)  
**Target Account:** `btech` (Bob Tech – IT OU)  
**Trigger Rules:** `Rule 60122` (Windows Logon Failure – Event ID 4625) & `Rule 60204` (Multiple Logon Failures)

---

## 🎯 Objective

Transition from passive detection to **automated incident response (SOAR-style containment)** using **Wazuh Active Response**. When the Wazuh Manager detects SMB brute-force attempts targeting `Win-DC01`, it automatically instructs the Windows agent to dynamically block the attacker's IP address (`192.168.56.101`) via Windows Defender Firewall (`netsh.exe`) for 300 seconds, working alongside the CIS Account Lockout Policy configured in Guide 05.

---

## 🛠️ Phase 1: Configure Wazuh Active Response on the Manager

1. **Open `/var/ossec/etc/ossec.conf` on the Wazuh Manager (`kali`):**
   ```bash
   sudo nano /var/ossec/etc/ossec.conf
   ```

2. **Define the `netsh` command with `<expect>srcip</expect>` inside `<ossec_config>`:**
   ```xml
   <command>
     <name>netsh</name>
     <executable>netsh.exe</executable>
     <expect>srcip</expect>
     <timeout_allowed>yes</timeout_allowed>
   </command>
   ```
   > **Note:** Linux endpoints use `firewall-drop` (`iptables`/`nftables`), which is incompatible with Windows. Because `<location>local</location>` executes the response directly on `Win-DC01`, `netsh` must be used instead, and `<expect>srcip</expect>` is required so `wazuh-execd` registers the IP-based command (`netsh300`).

3. **Add the `<active-response>` block inside `<ossec_config>` to trigger on rules `60122` and `60204`:**
   ```xml
   <active-response>
     <disabled>no</disabled>
     <command>netsh</command>
     <location>local</location>
     <rules_id>60122,60204</rules_id>
     <timeout>300</timeout>
   </active-response>
   ```

4. **Validate XML syntax, restart `wazuh-manager`, and verify `netsh300` is loaded:**
   ```bash
   sudo /var/ossec/bin/wazuh-analysisd -t
   sudo systemctl restart wazuh-manager
   sudo /var/ossec/bin/agent_control -L
   ```

---

## 🔐 Phase 2: Simulate an SMB Brute-Force Attack

1. **Launch a controlled SMB authentication attack from Kali Linux (`192.168.56.101`) against standard domain user `btech` on `Win-DC01` (`192.168.56.10`):**
   > **Operational Safety Tip (Post-Guide 05 CIS Hardening):** Because Guide 05 enforced a 5-attempt Account Lockout Policy (including `Allow Administrator account lockout: Enabled`), testing against standard IT user `btech` instead of `Administrator` validates both host-level Account Lockout and Wazuh Active Response firewall containment without locking out your built-in Domain Administrator account.

   ```bash
   netexec smb 192.168.56.10 -u btech -p /usr/share/wordlists/fasttrack.txt --continue-on-success
   ```

2. **Observe Dual Defense-in-Depth Containment:**
   * **Host-Level Account Lockout:** After 5 failed logon attempts (`Event ID 4625`), Active Directory locks `btech` (`Company.local\btech:Autumn2020 STATUS_ACCOUNT_LOCKED_OUT`).
   * **Network-Level Firewall Block:** Wazuh Active Response immediately executes `netsh.exe` on `Win-DC01`, blocking `192.168.56.101` and stalling all subsequent probes with `Connection Error: The NETBIOS connection with the remote host timed out`.

---

<img width="1229" height="686" alt="image" src="https://github.com/user-attachments/assets/fb49e957-e8b4-45b4-ab6a-d145c5d17c29" />

## 🔍 Phase 3: Verify Detection & Firewall Containment

1. **Inspect Logon Failure Alerts in Wazuh:**
   * Navigate to **Explore > Threat Hunting** in the Wazuh Dashboard and filter for `60122` (`Logon Failure - Unknown user or bad password`).
   * Because blocking the Wazuh Manager's IP (`192.168.56.101`) temporarily pauses agent log shipping on port `1514`, all 5 buffered Windows `Event ID 4625` alerts flush into the dashboard once communication resumes.

<img width="1913" height="601" alt="Screenshot 2026-12-20 170852" src="https://github.com/user-attachments/assets/5cdb2238-acc3-4b9a-bb90-7a2808ab3599" />

2. **Verify Dynamic Windows Defender Firewall Rules on `Win-DC01`:**
   * Open **PowerShell as Administrator** on `Win-DC01` within the 300-second window and confirm Wazuh created dynamic Inbound and Outbound block rules (`WAZUH ACTIVE RESPONSE BLOCKED IP`):
   ```powershell
   Get-NetFirewallRule -DisplayName "*WAZUH*" | Select-Object DisplayName, Enabled, Action, Direction
   ```

<img width="1652" height="307" alt="image" src="https://github.com/user-attachments/assets/2780ccb1-d131-43db-b9da-bbe5803ad608" />

3. **Verify Local Active Response Log Monitoring on `Win-DC01`:**
   * Inspect `ossec.log` to confirm the Windows agent is actively monitoring `active-response\active-responses.log`:

```powershell
Select-String -Path "C:\Program Files (x86)\ossec-agent\ossec.log" -Pattern "active-response|netsh" | Select-Object -Last 10
```

<img width="1609" height="453" alt="image" src="https://github.com/user-attachments/assets/f1f62788-aecb-4fee-bfe9-29377f735d19" />

---

## 🧹 Phase 4: Verify Cleanup & Restored Connectivity

1. **Unlock `btech` & Clear Remaining Firewall Block Rules on `Win-DC01`:**
   * After the 300-second `<timeout>` window elapses (or immediately when manually clearing block rules), unlock the `btech` account and verify that no active `WAZUH` block rules remain:
   ```powershell
   Unlock-ADAccount -Identity btech
   Remove-NetFirewallRule -DisplayName "*WAZUH*" -ErrorAction SilentlyContinue
   Get-NetFirewallRule -DisplayName "*WAZUH*"
   ```

2. **Verify Restored Network Connectivity from Kali Linux:**
   ```bash
   ping -c 2 192.168.56.10
   ```

<img width="715" height="235" alt="image" src="https://github.com/user-attachments/assets/c8d31e13-05e1-4fcb-b6eb-7f395897ca4b" />

3. **Confirm Active Response Audit Events in Wazuh Dashboard:**
   * In **Explore > Threat Hunting**, search for `active-response` to verify the full end-to-end audit trail (`Rule 657` `active-response/bin/netsh.exe - add`, `Rule 100100` Sysmon process creation for `netsh.exe`, and `Rule 657` `active-response/bin/netsh.exe - delete`).

<img width="1900" height="719" alt="image" src="https://github.com/user-attachments/assets/742a8cda-6da4-4737-8eb4-7a1ce43fc6e2" />

---

## 📝 Key Lessons Learned

1. **OS-Specific Active Response Binaries & `<expect>` Fields:** Windows endpoints require `netsh.exe` rather than Linux `firewall-drop`, and `<expect>srcip</expect>` must be declared in `<command>` so `wazuh-execd` registers the IP-blocking trigger (`netsh300`).
2. **Manager/Attacker Co-Location Impact:** Hosting the Wazuh Manager on the same Kali VM (`192.168.56.101`) used for attack simulations causes the Windows agent to temporarily buffer telemetry while the Manager's IP is blocked at the firewall. In production, the SIEM Manager IP must always be whitelisted under `<global><white_list>`.
3. **Layered Defense-in-Depth:** Combining CIS Account Lockout policies (Guide 05) with automated Wazuh Active Response containment (Guide 06) stops both credential guessing on targeted user accounts (`btech` locked out after 5 attempts) and follow-on network exploitation from the attacker's IP.
