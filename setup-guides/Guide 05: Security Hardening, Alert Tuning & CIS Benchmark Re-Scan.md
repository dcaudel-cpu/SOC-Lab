# Guide 05: CIS Windows Server 2025 Hardening & SIEM Rule Tuning

**Date:** December 20, 2026  
**SIEM Manager:** Kali Linux (`192.168.56.101`)  
**Target Domain Controller:** `Win-DC01` / `DC-COMPANY` (`Company.local` – `192.168.56.10`)  
**Baseline Reference:** Guide 03 (27% CIS SCA Score) & Guide 04 (Offensive Validation Findings)

---

## 🎯 Objective

Close the detection-to-remediation loop by tuning the false-positive `Rule 61640` (`explorer.exe`) and benign Sysmon `QueryThread` (`Rule 61602`) alerts identified during Guide 04, applying high-impact **CIS Microsoft Windows Server 2025 Benchmark** Group Policy and registry hardening controls on `Win-DC01`, and verifying an improved **Security Configuration Assessment (SCA)** compliance score in Wazuh.

---

## 🛠️ Step 1: Tune Benign Sysmon False Positives (`local_rules.xml`)

During Guide 04, `Rule 61640` (*Sysmon - Suspicious Process - explorer.exe*, Level 12) fired repeatedly during standard desktop activity, alongside benign Sysmon `QueryThread` async I/O abort notices (`Rule 61602`, `HRESULT 0x800703E3`) during startup bursts. Anchoring `explorer.exe` to its legitimate `C:\Windows\` path suppresses desktop noise while preserving alerts if an attacker spawns a spoofed `explorer.exe` binary from another directory (such as `C:\Users\Public\` or `C:\Temp\`).

1. **Open `local_rules.xml` on the Wazuh Manager (`kali`):**
   ```bash
   sudo nano /var/ossec/etc/rules/local_rules.xml
   ```

2. **Add `Rule 100103` and `Rule 100104` inside the `<group name="sysmon,tuning,">` block** created in Guide 03:
   ```xml
     <!-- Suppress legitimate Windows Explorer execution from C:\Windows\ -->
     <rule id="100103" level="0">
       <if_sid>61640</if_sid>
       <field name="win.eventdata.image" type="pcre2">(?i)^C:\\Windows\\explorer\.exe$</field>
       <description>Sysmon - Suppress legitimate C:\Windows\explorer.exe activity</description>
     </rule>

     <!-- Suppress benign Sysmon QueryThread I/O abort notices (0x800703E3) -->
     <rule id="100104" level="0">
       <if_sid>61602</if_sid>
       <field name="win.system.message" type="pcre2">0x800703E3</field>
       <description>Sysmon - Suppress benign QueryThread I/O abort error</description>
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
     * **Enforce password history:** `24 passwords remembered` (CIS Check `38500`)
     * **Maximum password age:** `60 days` (CIS Check `38501`)
     * **Minimum password age:** `1 day` — prevents immediate 24-password cycling to reuse old passwords (CIS Check `38502`)
     * **Minimum password length:** `14 characters` (CIS Check `38503`)
     * **Password must meet complexity requirements:** `Enabled`

3. **Configure CIS Account Lockout Policy Settings:**
   * Navigate to **Account Policies > Account Lockout Policy** and set:
     * **Account lockout duration:** `15 minutes` (CIS Check `38505`)
     * **Account lockout threshold:** `5 invalid logon attempts` (CIS Check `38506`)
     * **Allow Administrator account lockout:** `Enabled`
     * **Reset account lockout counter after:** `15 minutes` (CIS Check `38507`)

---

<img width="1379" height="674" alt="image" src="https://github.com/user-attachments/assets/df4e8dee-4b7a-4b8d-b625-8e3476a58854" />

<img width="1414" height="1028" alt="image" src="https://github.com/user-attachments/assets/cd011d7e-de89-407c-8d35-b169c82b5ea1" />


## 🛡️ Step 3: Restrict Anonymous Enumeration & Enforce Network Hardening

During Guide 04 Phase 1, `netexec` confirmed that while SMBv1 was disabled and SMB signing was enforced, **SMB null session authentication (`Null Auth:True`)** succeeded at the protocol level. Applying CIS network security controls blocks anonymous enumeration and hardens legacy authentication protocols.

1. **Apply CIS Network Security & Anonymous Access Restrictions in PowerShell (Run as Administrator on `Win-DC01`):**
   ```powershell
   # Block anonymous enumeration of SAM accounts and shares (CIS 2.3.10.2 & 2.3.10.3)
   Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RestrictAnonymousSAM" -Value 1 -Type DWord
   Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RestrictAnonymous" -Value 2 -Type DWord

   # Prevent Everyone permissions from applying to anonymous users (CIS 2.3.10.5)
   Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "EveryoneIncludesAnonymous" -Value 0 -Type DWord

   # Restrict anonymous access to Named Pipes and Shares
   Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" -Name "RestrictNullSessAccess" -Value 1 -Type DWord

   # Enforce NTLMv2 response only and refuse LM & NTLM (CIS 2.3.11.7)
   Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "LmCompatibilityLevel" -Value 5 -Type DWord

   # Ensure SMBv1 remains completely disabled
   Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
   ```

2. **Force Group Policy Refresh:**
   ```powershell
   gpupdate /force
   ```

3. **Verify Anonymous Enumeration Restrictions from Kali Linux:**
   ```bash
   netexec smb 192.168.56.10 -u '' -p '' --shares
   netexec smb 192.168.56.10 -u '' -p '' --users
   netexec smb 192.168.56.10 -u '' -p '' --pass-pol
   ```
   * **Verification Finding:** While Active Directory Domain Controllers retain basic protocol-level `IPC$` handshake negotiation (`Null Auth:True`) for legacy compatibility, all post-authentication enumeration vectors (`--shares`, `--users`, `--pass-pol`) were completely blocked (`STATUS_ACCESS_DENIED` / zero data returned).

---

<img width="1461" height="407" alt="image" src="https://github.com/user-attachments/assets/fc1f2799-59fa-43bc-82d5-230949b41a64" />


## 📊 Step 4: Trigger SCA Re-Scan & Verify Compliance Gain

Restarting the Wazuh Windows agent triggered an immediate re-evaluation against the **CIS Microsoft Windows Server 2025 Benchmark** (398 total checks).

1. **Restart the Wazuh Agent on `Win-DC01`:**
   ```powershell
   Restart-Service -Name WazuhSvc
   ```

2. **Verify Updated SCA Score in the Wazuh Dashboard:**
   * Navigated to **Configuration Assessment** (`Win-DC01`) and confirmed that all Password Policy (`38500`–`38503`) and Account Lockout (`38505`–`38507`) checks flipped to **Passed**, raising the overall benchmark score from **27%** to **28% (114 Passed / 284 Failed)**.

| Metric / Control | Guide 03 Baseline | Guide 05 Post-Hardening | Status |
| :--- | :--- | :--- | :--- |
| **CIS Windows Server 2025 SCA Score** | **27%** | **28% (114 Passed / 284 Failed)** | Improved |
| **Enforce Password History (`38500`)** | `0 passwords` (Failed) | `24 passwords remembered` | **Passed** |
| **Minimum Password Age (`38502`)** | `0 days` (Failed) | `1 day` | **Passed** |
| **Minimum Password Length (`38503`)** | `< 14 chars` (Failed) | `14 characters` | **Passed** |
| **Account Lockout Policy (`38505`–`38507`)** | `Disabled / 0` (Failed) | `5 attempts / 15 min lockout` | **Passed** |
| **Anonymous Share / User / Policy Enum** | Unrestricted / Exposed | Blocked (`STATUS_ACCESS_DENIED`) | **Verified** |

<img width="1703" height="748" alt="image" src="https://github.com/user-attachments/assets/9665bc81-451d-40be-970c-c462e5b1c9fb" />


---

## 📝 Key Lessons Learned

1. **Path-Scoped Allowlisting Preserves Detection Coverage:** Anchoring `Rule 100103` with `^C:\\Windows\\explorer\.exe\$` eliminates false positives from the genuine Windows shell while still alerting if malware drops or executes a masqueraded `explorer.exe` in a user-writable directory.
2. **Protocol Handshake vs. Effective Access on Domain Controllers:** Testing with `netexec` demonstrated why security validation must verify actual enumeration flags (`--shares`, `--users`, `--pass-pol`) rather than relying solely on banner flags like `Null Auth:True`.
3. **Closed-Loop Purple-Team Lifecycle:** Combining offensive emulation (Guide 04) with targeted SIEM rule tuning and CIS benchmark remediation (Guide 05) produces measurable, auditable security improvements.


