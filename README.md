# Enterprise Active Directory & Wazuh SIEM/XDR Purple-Team Homelab

An end-to-end **Security Operations Center (SOC) & Detection Engineering** homelab built on **Windows Server 2025** and **Kali Linux**, instrumented with **Wazuh SIEM/XDR**, **Sysmon**, and **Real-Time File Integrity Monitoring (FIM)**.

This repository documents the full purple-team lifecycle across eight progressive, hands-on engineering guides—from isolated infrastructure deployment and baseline CIS auditing to offensive Active Directory exploitation, custom SIEM rule engineering, automated SOAR containment, and MITRE ATT&CK incident investigation.

---

## 🏗️ Lab Architecture & Network Topology

All systems operate inside an isolated Oracle VirtualBox Host-Only subnet (`192.168.56.0/24`) so simulated attacks, malware payloads, and Active Directory traffic remain strictly contained from the host network.

```text
+-------------------------------------------------------------------+
|              VirtualBox Isolated Lab (192.168.56.0/24)            |
|                                                                   |
|  +-----------------------------+   +---------------------------+  |
|  |       Kali Linux Node       |   |   Win-DC01 (DC-COMPANY)   |  |
|  |       192.168.56.101        |   |       192.168.56.10       |  |
|  |                             |   |                           |  |
|  | • Wazuh Manager, Indexer &  |   | • Windows Server 2025     |  |
|  |   Dashboard (SIEM/XDR)      |<=>| • Active Directory        |  |
|  | • Red Team Tooling (Nmap,   |   |   (Company.local)          |  |
|  |   NetExec, Impacket,        |   | • Sysmon + Wazuh Agent    |  |
|  |   Msfvenom, Hashcat)        |   | • Real-Time FIM (syscheck)|  |
|  +-----------------------------+   +---------------------------+  |
+-------------------------------------------------------------------+
```

### Environment Specifications

| Hostname | Role | Operating System | IP Address | Allocated Resources | Key Services & Tools |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`kali`** | SIEM Server & Red Team Node | Kali Linux | `192.168.56.101` | 6 GB RAM | Wazuh Manager/Indexer/Dashboard, Nmap, NetExec, Impacket, Msfvenom, Hashcat |
| **`Win-DC01`** | Monitored Domain Controller | Windows Server 2025 (Build 26100) | `192.168.56.10` | 4 GB RAM | Active Directory (`Company.local`), DNS, Sysmon, Wazuh Agent, Windows Defender |

---

## 📚 Sequential Engineering Guides

1. **[Guide 01: Lab Architecture & Virtual Network Setup](./setup-guides/Guide%2001%3A%20Lab%20Architecture%20%26%20Virtual%20Network%20Setup.md)**
   * Architected the isolated `192.168.56.0/24` Host-Only lab, deployed an all-in-one Wazuh SIEM/XDR stack on Kali Linux, and performed offline Windows Agent enrollment via local HTTP staging.
2. **[Guide 02: Windows Endpoint Telemetry with Sysmon & Wazuh](./setup-guides/Guide%2002%3A%20Windows%20Endpoint%20Telemetry%20with%20Sysmon%20%26%20Wazuh.md)**
   * Promoted `Win-DC01` to the `Company.local` Domain Controller, structured Organizational Units (IT, HR, Finance) with realistic domain user accounts (`btech`), and deployed Sysmon for granular process, file, and registry visibility.
3. **[Guide 03: File Integrity Monitoring (FIM), Alert Tuning & CIS Baseline](./setup-guides/Guide%2003%3A%20File%20Integrity%20Monitoring%20%28FIM%29%2C%20Alert%20Tuning%20%26%20CIS%20Baseline.md)**
   * Suppressed benign background process noise in `local_rules.xml`, configured real-time File Integrity Monitoring (`syscheck`) on sensitive paths (`Desktop`, `hosts`), and established a **27% CIS Microsoft Windows Server 2025 Benchmark** baseline score.
4. **[Guide 04: Offensive Testing & Detection Validation](./setup-guides/Guide%2004%3A%20Offensive%20Testing%20%26%20Detection%20Validation.md)**
   * Executed multi-tactic adversary emulation from Kali (`nmap`, `netexec`, `smbclient` password spraying, `msfvenom` payload drop, `hosts` tampering, Base64 PowerShell, and `HKCU\...\Run` persistence) and validated detections across Windows Defender, Sysmon, and Wazuh FIM.
5. **[Guide 05: Security Hardening, Alert Tuning & CIS Benchmark Re-Scan](./setup-guides/Guide%2005%3A%20Security%20Hardening%2C%20Alert%20Tuning%20%26%20CIS%20Benchmark%20Re-Scan.md)**
   * Tuned path-scoped false positives (`explorer.exe` `Rule 100103`, Sysmon `QueryThread` `Rule 100104`), enforced CIS Group Policy password/lockout controls (`14-char` minimum, `24` history, `5-attempt` lockout), blocked anonymous SMB/SAM enumeration, and raised the CIS SCA score to **28% (114 Passed)**.
6. **[Guide 06: Automated Incident Response & Active Containment](./setup-guides/Guide%2006%3A%20Automated%20Incident%20Response%20%26%20Active%20Containment.md)**
   * Engineered SOAR-style automated containment using Wazuh Active Response (`netsh.exe` with `<expect>srcip</expect>`), automatically blocking `192.168.56.101` in Windows Defender Firewall for 300 seconds upon detecting SMB brute-force attempts against `btech`.
7. **[Guide 07: Active Directory Exploitation & Custom Detection Engineering](./setup-guides/Guide%2007%3A%20Active%20Directory%20Exploitation%20%26%20Custom%20Detection%20Engineering.md)**
   * Performed authenticated Kerberoasting (`impacket-GetUserSPNs` + `hashcat -m 19700` against Windows Server 2025 AES-256 TGS tickets), simulated `comsvcs.dll` LSASS memory dumping (`Rule 100202`) and `schtasks.exe` persistence (`Rule 100203`), and identified an Event ID `4769` Kerberos audit policy visibility gap.
8. **[Guide 08: Remote Intrusion Chain & MITRE ATT&CK Investigation](./setup-guides/Guide%2008%3A%20Remote%20Intrusion%20Chain%20%26%20MITRE%20ATT%26CK%20Investigation.md)**
   * Executed a multi-stage remote intrusion chain (`impacket-psexec` blocked by Defender → `netexec smb -x` WMI execution over port `445`), ran Active Directory domain discovery (`Rule 100205`), cleared the Application event log (`wevtutil cl Application`, `Rule 63104`), and reconstructed the timeline in the Wazuh MITRE ATT&CK dashboard.

---

## 🛡️ MITRE ATT&CK & Detection Engineering Coverage

| MITRE Tactic | Technique & ID | Offensive Simulation | Telemetry Source & Rule ID |
| :--- | :--- | :--- | :--- |
| **Reconnaissance / Discovery** | Network & Share Enumeration (`T1046`, `T1135`) | `nmap` service scan & `netexec` SMB null session checks | Windows Security `Event ID 4624` (`ANONYMOUS LOGON`) |
| **Credential Access** | Password Spraying & Brute Force (`T1110.003`) | `smbclient` & `netexec` spray against `Administrator` / `btech` | Windows Security `Event ID 4625` (`Rule 60122`) & `Event ID 4740` |
| **Credential Access** | Kerberoasting (`T1558.003`) | `impacket-GetUserSPNs` AES-256 (`etype 18`) + `hashcat -m 19700` | Custom `Rule 100201` (Kerberos `Event ID 4769` audit gap identified) |
| **Credential Access** | LSASS Memory Dumping (`T1003.001`) | `rundll32.exe comsvcs.dll, MiniDump` on `lsass.exe` | Sysmon `Event ID 1` — Custom **`Rule 100202`** (Level 14) |
| **Execution & Payload Drop** | Ingress Tool Transfer & Encoded PowerShell (`T1105`, `T1059.001`) | `msfvenom` reverse shell drop & `-Enc` PowerShell | Windows Defender Quarantine, Sysmon `Event ID 11` (**`Rules 92207, 92213`**) |
| **Persistence** | Registry Run Keys & Scheduled Tasks (`T1547.001`, `T1053.005`) | `HKCU\...\Run` key & `schtasks.exe /create` | Sysmon `Event ID 1` — Custom **`Rule 100203`** (Level 10) |
| **Lateral Movement** | Remote WMI Execution & Valid Accounts (`T1550.002`, `T1078.002`) | `impacket-psexec` & `netexec smb -x` as `svc_admin` | Windows NTLM Remote Logon (**`Rule 92652`**) & Defender Block |
| **Discovery** | Domain Group & Trust Enumeration (`T1087.002`, `T1069.002`) | `net group "Domain Admins" /domain`, `nltest /domain_trusts` | Sysmon `Event ID 1` — Custom **`Rule 100205`** (Level 10) |
| **Defense Evasion** | Indicator Removal: Clear Event Logs (`T1070.001`) | `wevtutil cl Application` | Windows Audit **`Rule 63104`** & Sysmon `Event ID 1` (**`Rule 100100`**) |
| **Impact / Integrity** | Stored Data Manipulation (`T1565.001`) | Tampering with `C:\Windows\System32\drivers\etc\hosts` | Wazuh Real-Time FIM (`syscheck` — **`Rule 550`**) |

---

## 💡 Key Engineering Takeaways

* **Windows Server 2025 Default Hardening:** Testing directly against Server 2025 revealed modern default defenses in action—enforced SMBv3 signing, AES-256 (`0x12`) Kerberos TGS encryption over legacy RC4, real-time Windows Defender quarantine of `impacket-psexec`, and host firewall blocking of interactive DCOM/RPC ports.
* **Path-Scoped SIEM Tuning:** Suppressing noisy baseline binaries (`svchost.exe`, `explorer.exe`) via exact system-path regex rules (`^C:\\Windows\\...`) eliminated false positives while preserving high-severity alerts for masqueraded binaries in user-writable directories.
* **Closed-Loop Purple-Team Validation:** Every hardening control (CIS password/lockout GPOs, LSA anonymous restrictions, and Wazuh `netsh.exe` Active Response) was verified against live offensive tooling from Kali Linux rather than relying solely on configuration checklists.




