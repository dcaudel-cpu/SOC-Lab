# Guide 06: Automated Threat Containment with Wazuh Active Response

**Date:** December 20, 2026  
**SIEM Manager & Attacker Host:** Kali Linux (`192.168.56.101`)  
**Target Domain Controller:** `Win-DC01` / `DC-COMPANY` (`Company.local` – `192.168.56.10`)  
**Trigger Rules:** `Rule 60122` (Windows Logon Failure – Event ID 4625) & `Rule 60204` (Multiple Logon Failures)

---

## 🎯 Objective

Transition from passive detection to **automated incident response (SOAR-style containment)** using **Wazuh Active Response**. When the Wazuh Manager detects SMB brute-force attempts targeting `Win-DC01`, it automatically instructs the Windows agent to dynamically block the attacker's IP address (`192.168.56.101`) via Windows Defender Firewall (`netsh.exe`) for 300 seconds.

---

## 🛠️ Phase 1: Configure Wazuh Active Response on the Manager

1. **Open `/var/ossec/etc/ossec.conf` on the Wazuh Manager (`kali`):**
   ```bash
   sudo nano /var/ossec/etc/ossec.conf
   ```

2. **Verify the `netsh` command is defined inside `<ossec_config>`:**
   ```xml
   <command>
     <name>netsh</name>
     <executable>netsh.exe</executable>
     <timeout_allowed>yes</timeout_allowed>
   </command>
   ```
   > **Note:** Linux endpoints use `firewall-drop` (`iptables`/`nftables`), which is incompatible with Windows. Because `<location>local</location>` executes the response directly on `Win-DC01`, `netsh` must be used instead.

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

4. **Validate XML syntax and restart `wazuh-manager`:**
   ```bash
   sudo /var/ossec/bin/wazuh-analysisd -t
   sudo systemctl restart wazuh-manager
   ```

---

## 🔐 Phase 2: Simulate an SMB Brute-Force Attack

1. **Launch a controlled SMB authentication attack from Kali Linux (`192.168.56.101`) against `Win-DC01` (`192.168.56.10`):**
   > **Operational Safety Tip (Post-Guide 05 CIS Hardening):** Because Guide 05 enforced a 5-attempt Account Lockout Policy (including `Allow Administrator account lockout: Enabled`), test against a non-existent user (`-u fakeuser`) rather than `-u Administrator` so you trigger `Event ID 4625` (`Rule 60122`) without locking out your domain admin session.

   ```bash
   netexec smb 192.168.56.10 -u btech -p /usr/share/wordlists/fasttrack.txt --continue-on-success
   ```


2. **Observe Automated Firewall Containment:**
   `netexec` initially resolves the SMB banner for `DC-COMPANY`, then immediately stalls with connection timeouts (`Connection Error: The NETBIOS connection with the remote host timed out`) as Windows Defender Firewall drops all subsequent packets from `192.168.56.101`.
---


<img width="1229" height="686" alt="image" src="https://github.com/user-attachments/assets/fb49e957-e8b4-45b4-ab6a-d145c5d17c29" />



## 🔍 Phase 3: Verify Detection & Firewall Containment

1. **Inspect Logon Failure Alerts in Wazuh:**
   * Navigate to **Explore > Threat Hunting** in the Wazuh Dashboard and filter for `rule.id:(60122 OR 60204)`.
   * Because blocking the Wazuh Manager's IP (`192.168.56.101`) temporarily pauses agent log shipping on port `1514`, buffered Windows `Event ID 4625` alerts flush into the dashboard once the 300-second block expires or is cleared.


<img width="1913" height="601" alt="Screenshot 2026-12-20 170852" src="https://github.com/user-attachments/assets/5cdb2238-acc3-4b9a-bb90-7a2808ab3599" />
   

2. **Verify Dynamic Windows Defender Firewall Rules on `Win-DC01`:**
   * Open **PowerShell as Administrator** on `Win-DC01` and confirm Wazuh created dynamic Inbound and Outbound block rules for `192.168.56.101`:
   ```powershell
   Get-NetFirewallRule -DisplayName "*WAZUH*" | Select-Object DisplayName, Enabled, Action, Direction
   ```

   <!-- SCREENSHOT 3: PowerShell output showing WAZUH ACTIVE RESPONSE Inbound/Outbound Block rules -->

3. **Verify Local Active Response Execution Logs on `Win-DC01`:**
   * Inspect `ossec.log` to confirm `netsh.exe` executed upon receiving the Manager's trigger:

```powershell
Select-String -Path "C:\Program Files (x86)\ossec-agent\ossec.log" -Pattern "active-response|netsh" | Select-Object -Last 10
```

<img width="1609" height="453" alt="image" src="https://github.com/user-attachments/assets/f1f62788-aecb-4fee-bfe9-29377f735d19" />

---

## 🧹 Phase 4: Verify Cleanup & Restored Connectivity

1. **Confirm or Clear Remaining Firewall Block Rules on `Win-DC01`:**
   * After the 300-second `<timeout>` window elapses (or immediately if cleaning up multi-threaded duplicate block rules), verify that no active `WAZUH` block rules remain:

```powershell
Remove-NetFirewallRule -DisplayName "*WAZUH*" -ErrorAction SilentlyContinue
Get-NetFirewallRule -DisplayName "*WAZUH*"
```


---

## 🧹 Phase 4: Verify Cleanup & Restored Connectivity

1. **Confirm or Clear Remaining Firewall Block Rules on `Win-DC01`:**
   * After the 300-second `<timeout>` window elapses (or immediately if cleaning up multi-threaded duplicate block rules), verify that no active `WAZUH` block rules remain:
   ```powershell
   Remove-NetFirewallRule -DisplayName "*WAZUH*" -ErrorAction SilentlyContinue
   Get-NetFirewallRule -DisplayName "*WAZUH*"
   ```

2. **Verify Restored Network Connectivity from Kali Linux:**
   ```bash
   ping -c 2 192.168.56.10
   ```

   <!-- SCREENSHOT 5: Kali terminal showing successful ping replies from 192.168.56.10 -->

3. **Confirm Active Response Audit Events in Wazuh Dashboard:**
   * In **Explore > Threat Hunting**, filter by `rule.groups:"active_response"` to verify the full detection-to-containment audit trail in the SIEM.

   <!-- SCREENSHOT 6: Wazuh Threat Hunting filtered by rule.groups:"active_response" -->

---

## 📝 Key Lessons Learned

1. **OS-Specific Active Response Binaries:** Always match the Active Response `<command>` to the target endpoint OS (`netsh` or `win_route-null` for Windows vs. `firewall-drop` for Linux).
2. **Manager/Attacker Co-Location Impact:** Hosting the Wazuh Manager on the same Kali VM (`192.168.56.101`) used for attack simulations causes the Windows agent to temporarily buffer telemetry while the Manager's IP is blocked at the firewall. In production, the SIEM Manager IP must always be whitelisted under `<global><white_list>`.
3. **Layered Defense-in-Depth:** Combining CIS Account Lockout policies (Guide 05) with automated Wazuh Active Response containment (Guide 06) stops both credential guessing at the host level and follow-on network exploitation at the firewall.
