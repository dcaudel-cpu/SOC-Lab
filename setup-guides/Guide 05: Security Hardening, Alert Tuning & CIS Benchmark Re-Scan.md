# Guide 05: CIS Windows Server 2025 Hardening & SIEM Rule Tuning

**Date:** December 19, 2026  
**SIEM Manager:** Kali Linux (`192.168.56.101`)  
**Target Domain Controller:** `Win-DC01` / `DC-COMPANY` (`Company.local` – `192.168.56.10`)  
**Baseline Reference:** Guide 03 (27% CIS SCA Score) & Guide 04 (Offensive Validation Findings)

---

## 🎯 Objective

Close the detection-to-remediation loop by tuning the false-positive `Rule 61640` (`explorer.exe`) alert identified during Guide 04, applying high-impact **CIS Microsoft Windows Server 2025 Benchmark** Group Policy and registry hardening controls on `Win-DC01`, and verifying an improved **Security Configuration Assessment (SCA)** compliance score in Wazuh.

---

## 🛠️ Step 1: Tune Benign `Rule 61640` (`explorer.exe`) False Positives

During Guide 04, `Rule 61640` (*Sysmon - Suspicious Process - explorer.exe*, Level 12) fired repeatedly during standard desktop activity. Because legitimate `explorer.exe` launches exclusively from `C:\Windows\explorer.exe`, we can suppress benign Windows shell activity while preserving alerts if an attacker spawns a spoofed `explorer.exe` binary from another directory (such as `C:\Users\Public\` or `C:\Temp\`).

1. **Open `local_rules.xml` on the Wazuh Manager (`kali`):**
   ```bash
   sudo nano /var/ossec/etc/rules/local_rules.xml
   ```

2. **Add `Rule 100103` inside the `<group name="sysmon,tuning,">` block** created in Guide 03:
   ```xml
     <!-- Suppress legitimate Windows Explorer execution from C:\Windows\ -->
     <rule id="100103" level="0">
       <if_sid>61640</if_sid>
       <field name="win.eventdata.image" type="pcre2">(?i)^C:\\Windows\\explorer\.exe$</field>
       <description>Sysmon - Suppress legitimate C:\Windows\explorer.exe activity</description>
     </rule>
   ```

3. **Validate XML syntax and restart `wazuh-manager`:**
   ```bash
   sudo /var/ossec/bin/wazuh-analysisd -t
   sudo systemctl restart wazuh-manager
   ```

---

## 🔐 Step 2: Harden Account & Lockout Policies via Group Policy (`Win-DC01`)

From the Guide 03 SCA baseline and Guide 04 password spray validation, enforcing CIS-aligned password complexity and account lockout thresholds mitigates brute-force and password spraying attacks against `Company.local`.

1. **Open Group Policy Management (`gpmc.msc`) on `Win-DC01`:**
   * Navigate to **Forest: Company.local > Domains > Company.local > Default Domain Policy**.
   * Right-click **Default Domain Policy** and select **Edit**.

2. **Configure CIS Password Policy Settings:**
   * Navigate to **Computer Configuration > Policies > Windows Settings > Security Settings > Account Policies > Password Policy** and set:
     * **Enforce password history:** `24 passwords remembered`
     * **Maximum password age:** `60 days` (or `365 days` per modern NIST/CIS guidance)
     * **Minimum password age:** `1 day`
     * **Minimum password length:** `14 characters`
     * **Password must meet complexity requirements:** `Enabled`

3. **Configure CIS Account Lockout Policy Settings:**
   * Navigate to **Account Policies > Account Lockout Policy** and set:
     * **Account lockout duration:** `15 minutes`
     * **Account lockout threshold:** `5 invalid logon attempts`
     * **Reset account lockout counter after:** `15 minutes`

---

<img width="1379" height="674" alt="image" src="https://github.com/user-attachments/assets/df4e8dee-4b7a-4b8d-b625-8e3476a58854" />

<img width="1414" height="1028" alt="image" src="https://github.com/user-attachments/assets/cd011d7e-de89-407c-8d35-b169c82b5ea1" />


## 🛡️ Step 3: Restrict SMB Null Sessions & Enforce Network Hardening

During Guide 04 Phase 1, `netexec` confirmed that while SMBv1 was disabled and SMB signing was enforced, **SMB null session authentication (`Null Auth:True`)** succeeded at the protocol level. Applying CIS network security controls blocks anonymous enumeration and hardens legacy authentication protocols.

1. **Apply CIS Network Security & Anonymous Access Restrictions in PowerShell (Run as Administrator on `Win-DC01`):**
   ```powershell
   # Block anonymous enumeration of SAM accounts and shares (CIS 2.3.10.2 & 2.3.10.3)
   Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RestrictAnonymousSAM" -Value 1 -Type DWord
   Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RestrictAnonymous" -Value 1 -Type DWord

   # Prevent Everyone permissions from applying to anonymous users (CIS 2.3.10.5)
   Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "EveryoneIncludesAnonymous" -Value 0 -Type DWord

   # Enforce NTLMv2 response only and refuse LM & NTLM (CIS 2.3.11.7)
   Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "LmCompatibilityLevel" -Value 5 -Type DWord

   # Ensure SMBv1 remains completely disabled
   Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
   ```

2. **Force Group Policy Refresh:**
   ```powershell
   gpupdate /force
   ```

3. **Verify SMB Null Session Remediation from Kali Linux:**
   ```bash
   netexec smb 192.168.56.10 -u '' -p ''
   ```
   * **Expected Result:** Anonymous logon (`[+] Company.local\:`) is now denied (`STATUS_ACCESS_DENIED` or `STATUS_LOGON_FAILURE`).

---

<img width="1461" height="407" alt="image" src="https://github.com/user-attachments/assets/fc1f2799-59fa-43bc-82d5-230949b41a64" />


## 📊 Step 4: Trigger SCA Re-Scan & Verify Compliance Gain

Wazuh SCA scans run periodically by default, so restarting the Windows agent forces an immediate policy re-evaluation against the **CIS Microsoft Windows Server 2025 Benchmark**.

1. **Restart the Wazuh Agent on `Win-DC01`:**
   ```powershell
   Restart-Service -Name WazuhSvc
   ```

2. **Verify Updated SCA Score in the Wazuh Dashboard:**
   * Navigate to **Configuration Assessment** (or **Modules > Security Configuration Assessment**) and select **`Win-DC01`**.
   * Confirm that the previously failed CIS checks for **Password Policy**, **Account Lockout**, and **Anonymous Access / LAN Manager Authentication** now show as **Passed**, increasing the overall benchmark score above the **27% baseline**.

<!-- Replace with your GitHub screenshot once uploaded -->
<!-- <img width="1689" height="816" alt="05 - Improved CIS SCA Score" src="YOUR_GITHUB_IMAGE_URL" /> -->

---

## 📝 Key Lessons Learned

1. **Path-Scoped Allowlisting Preserves Detection Coverage:** Anchoring `Rule 100103` with `^C:\\Windows\\explorer\.exe\$` eliminates false positives from the genuine Windows shell while still alerting if malware drops or executes a masqueraded `explorer.exe` in a user-writable directory.
2. **Closing Attack Paths Validated in Red-Team Testing:** Hardening `RestrictAnonymous` and `LmCompatibilityLevel` directly remediated the anonymous SMB session behavior discovered during Guide 04 reconnaissance.
3. **Continuous Purple-Team Lifecycle:** Combining offensive emulation (Guide 04) with targeted SIEM tuning and CIS benchmark remediation (Guide 05) transforms raw telemetry into measurable risk reduction.




