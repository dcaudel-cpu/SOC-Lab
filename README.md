# 🛡️ Enterprise SOC & Detection Engineering Homelab

A hands-on, end-to-end **Security Operations Center (SOC) & Detection Engineering Lab** built on **Oracle VirtualBox**, **Wazuh SIEM/XDR**, **Sysmon**, and **Windows Server 2025 Active Directory**.

This repository documents the full lifecycle of building a blue-team monitoring environment from scratch—moving from isolated network provisioning and endpoint telemetry hardening to custom XML detection engineering, purple-team adversary simulations, MITRE ATT&CK threat hunting, Python SOAR/IOC automation, and Tier 2/Tier 3 incident containment and eradication.

---

## 🏗️ Lab Architecture & Network Topology

All attack simulations, threat-intelligence lookups, and endpoint telemetry are strictly contained within an isolated Host-Only subnet (`192.168.56.0/24`) to prevent simulated malicious traffic or internal indicators from touching the host network.

    +-------------------------------------------------------------------+
    |                 Oracle VirtualBox Host-Only Network               |
    |                         (192.168.56.0/24)                         |
    |                                                                   |
    |  +-----------------------------+   +---------------------------+  |
    |  |         kali (SIEM)         |   |         Win-DC01          |  |
    |  |       192.168.56.101        |   |       192.168.56.10       |  |
    |  |-----------------------------|   |---------------------------|  |
    |  | • OS: Kali Linux (6 GB RAM) |   | • OS: Windows Server 2025 |  |
    |  | • Wazuh Manager / Indexer   |◄──┤ • Domain: Company.local   |  |
    |  | • Wazuh Dashboard (HTTPS)   |   | • Wazuh Agent + Sysmon    |  |
    |  | • Python IOC Triage Engine  |   | • Real-Time FIM (Syscheck)|  |
    |  | • Active Response Engine    |   | • CIS Benchmark Hardened  |  |
    |  | • Red Team Tooling (Impacket|   | • OUs: HR, IT, Finance    |  |
    |  |   Evil-WinRM, Nmap, Hydra)  |   | • IR Quarantine & Sinkhole|  |
    |  +-----------------------------+   +---------------------------+  |
    +-------------------------------------------------------------------+

### Virtual Machine Specifications

| Hostname | Role | Operating System | IP Address | Resources | Key Services & Tooling |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`kali`** | All-in-One SIEM Server, SOAR & Red Team Node | Kali Linux | `192.168.56.101` | 6 GB RAM | Wazuh Manager, Indexer & Dashboard, Python 3 IOC Triage (`soc_ioc_triage.py`), Impacket, Evil-WinRM, Nmap |
| **`Win-DC01`** (`DC-COMPANY`) | Monitored Active Directory Domain Controller | Windows Server 2025 | `192.168.56.10` | 4 GB RAM | AD DS (`Company.local`), DNS, Wazuh Agent, Sysmon v15, Windows Defender Firewall |

---

## 📚 Setup & Detection Engineering Guides (`setup-guides/`)

Each guide includes step-by-step configuration commands, custom detection XML, adversary simulation scripts, Wazuh Threat Hunting validation, and forensic screenshots:

| Guide | Title | Focus Area & Key Outcomes |
| :--- | :--- | :--- |
| **[Guide 01](setup-guides/Guide%2001%3A%20Lab%20Architecture%20%26%20Virtual%20Network%20Setup.md)** | **Lab Architecture & Virtual Network Setup** | Provisioned isolated `192.168.56.0/24` networking, deployed All-in-One Wazuh SIEM on Kali, and completed offline Windows Agent enrollment. |
| **[Guide 02](setup-guides/Guide%2002%3A%20Windows%20Endpoint%20Telemetry%20with%20Sysmon%20%26%20Wazuh.md)** | **Windows Endpoint Telemetry with Sysmon & Wazuh** | Configured `Win-DC01` (`Company.local`), structured HR/IT/Finance OUs, and deployed Sysmon for deep endpoint visibility. |
| **[Guide 03](setup-guides/Guide%2003%3A%20File%20Integrity%20Monitoring%20%28FIM%29%2C%20Alert%20Tuning%20%26%20CIS%20Baseline.md)** | **File Integrity Monitoring (FIM), Alert Tuning & CIS Baseline** | Reduced alert fatigue via custom suppression rules (`100101`–`100105`), enabled real-time FIM (`syscheck`), and audited CIS Server 2025 compliance. |
| **[Guide 04](setup-guides/Guide%2004%3A%20Offensive%20Testing%20%26%20Detection%20Validation.md)** | **Offensive Testing & Detection Validation** | Simulated recon, SMB password spraying, HTTP payload staging, `hosts` modification, encoded PowerShell, and Run-key persistence. |
| **[Guide 05](setup-guides/Guide%2005%3A%20Security%20Hardening%2C%20Alert%20Tuning%20%26%20CIS%20Benchmark%20Re-Scan.md)** | **Security Hardening, Alert Tuning & CIS Benchmark Re-Scan** | Hardened Windows Server security policies and Group Policy Objects (GPOs) to remediate baseline configuration findings. |
| **[Guide 06](setup-guides/Guide%2006%3A%20Automated%20Incident%20Response%20%26%20Active%20Containment.md)** | **Automated Incident Response & Active Containment** | Configured stateful firewall-drop Active Response policies on `Win-DC01` to automatically block attacker IPs on high-severity brute-force alerts. |
| **[Guide 07](setup-guides/Guide%2007%3A%20Active%20Directory%20Exploitation%20%26%20Custom%20Detection%20Engineering.md)** | **Active Directory Exploitation & Custom Detection Engineering** | Engineered detections for Kerberoasting (`Event ID 4769` RC4 `0x17`), `comsvcs.dll` LSASS memory dumps, and malicious scheduled tasks. |
| **[Guide 08](setup-guides/Guide%2008%3A%20Remote%20Intrusion%20Chain%20%26%20MITRE%20ATT%26CK%20Investigation.md)** | **Remote Intrusion Chain & MITRE ATT&CK Investigation** | Executed multi-stage SMB lateral movement (`services.exe`) and AD discovery commands (`net`, `nltest`, `whoami`), correlating full kill-chain timelines. |
| **[Guide 09](setup-guides/Guide%2009%3A%20C2%20Beaconing%2C%20DNS%20Telemetry%20%26%20Network%20Threat%20Hunting.md)** | **C2 Beaconing, DNS Telemetry & Network Threat Hunting** | Built network-layer detections for periodic PowerShell HTTP C2 check-ins (`Sysmon EID 3`) and high-entropy DNS tunneling queries (`Sysmon EID 22`). |
| **[Guide 10](setup-guides/Guide%2010%3A%20Credential%20Dumping%20%26%20Lateral%20Movement%20Detection.md)** | **Credential Dumping & Lateral Movement Detection** | Engineered rules for `NTDS.dit` / Registry SAM extraction (`ntdsutil.exe`, `reg.exe`) and remote WinRM/WMI execution (`Evil-WinRM` / `wsmprovhost.exe`). |
| **[Guide 11](setup-guides/Guide%2011%3A%20Phishing%20Email%20Triage%20%26%20Endpoint%20Execution%20Analysis.md)** | **Phishing Email Triage & Endpoint Execution Analysis** | Analyzed spoofed email headers (`SPF`/`DMARC` failures) and traced `Invoice_Q4_2026.bat` spawning hidden PowerShell execution (`-WindowStyle Hidden`) on `Win-DC01`. |
| **[Guide 12](setup-guides/Guide%2012%3A%20Automated%20IOC%20Enrichment%20%26%20Alert%20Triage.md)** | **Automated IOC Enrichment & Alert Triage** | Built `soc_ioc_triage.py` on Kali to extract `.eml` IOCs, hash attachments, defang URLs/IPs, score risk against `local_ti_feed.json`, and filter Wazuh false positives. |
| **[Guide 13](setup-guides/Guide%2013%3A%20Incident%20Containment%2C%20Endpoint%20Isolation%20%26%20Eradication.md)** | **Incident Containment, Endpoint Isolation & Eradication** | Executed PowerShell process termination, `hosts` DNS sinkholing, Windows Defender Firewall C2 blocking, `C:\IR_Quarantine` eradication, persistence sweeps, and Case #8841 closure. |

---

## 🧩 Custom Wazuh Detection & Tuning Catalog (`local_rules.xml`)

All custom rules are validated via `wazuh-analysisd -t` and mapped to MITRE ATT&CK tactics and techniques:

| Rule ID | Level | Category | Detection / Tuning Logic | Telemetry Source |
| :--- | :---: | :--- | :--- | :--- |
| **`100100`** | `5` | Baseline | Captures all Sysmon process creation events for downstream correlation | Sysmon Event ID 1 |
| **`100101`–`100105`** | `0` | Noise Tuning | Suppresses benign OS processes (`svchost.exe`, `explorer.exe`, `conhost.exe`, `MpCmdRun.exe`) and `0x800703E3` query thread notices | Sysmon Events 1, 2, 11 |
| **`100201`** | `12` | Credential Access | Flags Kerberoasting TGS requests using weak RC4 (`0x17`) encryption | Windows Security 4769 |
| **`100202`** | `14` | Credential Access | Detects living-off-the-land LSASS memory dumps via `rundll32.exe` + `comsvcs.dll` (`MiniDump`) | Sysmon Event ID 1 |
| **`100203`** | `10` | Persistence | Alerts on scheduled task creation via `schtasks.exe /create` | Sysmon Event ID 1 |
| **`100204`** | `13` | Lateral Movement | Detects remote SMB service execution (`services.exe` spawning `cmd.exe` or `powershell.exe`) | Sysmon Event ID 1 |
| **`100205`** | `10` | Discovery | Flags Active Directory domain/privilege enumeration (`net`, `nltest`, `whoami`) | Sysmon Event ID 1 |
| **`100206`** | `10` | Command & Control | Alerts on outbound network connections initiated by scripting binaries (`powershell.exe`, `powershell_ise.exe`, `cmd.exe`, `mshta.exe`, `rundll32.exe`) | Sysmon Event ID 3 |
| **`100207`** | `11` | Exfiltration / C2 | Flags anomalous DNS queries with subdomain labels exceeding 28 characters (DNS tunneling) | Sysmon Event ID 22 |
| **`100208`** | `14` | Credential Access | Detects Registry hive (`SAM`/`SYSTEM`/`SECURITY`) and `NTDS.dit` extraction via `reg.exe`, `ntdsutil.exe`, or `vssadmin.exe` | Sysmon Event ID 1 (`92026`) |
| **`100209`** | `12` | Lateral Movement | Detects remote command execution spawned by WinRM (`wsmprovhost.exe`) or WMI (`WmiPrvSE.exe`) | Sysmon Event ID 1 |

---

## 🎯 MITRE ATT&CK Coverage Matrix

| Tactic | Technique ID | Technique Name | Validated In |
| :--- | :--- | :--- | :--- |
| **Initial Access** | `T1566.001` | Phishing: Spearphishing Attachment | Guides 11, 12 |
| **Execution** | `T1059.001` / `T1059.003` | Command and Scripting Interpreter: PowerShell & Windows Command Shell | Guides 04, 11, 13 |
| **Credential Access** | `T1110.003` | Brute Force: Password Spraying | Guides 04, 06 |
| **Credential Access** | `T1558.003` | Steal or Forge Kerberos Tickets: Kerberoasting | Guide 07 |
| **Credential Access** | `T1003.001` | OS Credential Dumping: LSASS Memory | Guide 07 |
| **Credential Access** | `T1003.002` / `T1003.003` | OS Credential Dumping: SAM & NTDS | Guide 10 |
| **Persistence** | `T1547.001` | Boot or Logon Autostart Execution: Registry Run Keys | Guides 04, 13 |
| **Persistence** | `T1053.005` | Scheduled Task/Job: Scheduled Task | Guides 07, 13 |
| **Discovery** | `T1087.002` / `T1069.002` | Domain Account & Domain Groups Discovery | Guides 08, 11 |
| **Lateral Movement** | `T1021.002` / `T1569.002` | Remote Services: SMB/Admin Shares & Service Execution | Guide 08 |
| **Lateral Movement** | `T1021.006` / `T1047` | Windows Remote Management (WinRM) & WMI | Guide 10 |
| **Command & Control** | `T1105` | Ingress Tool Transfer | Guides 04, 09 |
| **Command & Control** | `T1071.001` / `T1071.004` | Application Layer Protocol: Web Protocols & DNS | Guides 09, 13 |
| **Exfiltration** | `T1048.003` | Exfiltration Over Unencrypted Non-C2 Protocol (DNS) | Guide 09 |

---

## 🛠️ Core Technologies & Skills Demonstrated

* **SIEM & XDR Engineering:** Wazuh Manager, Indexer, Dashboard, custom XML rules, Sysmon schema mapping, and Active Response automation.
* **SOAR & Python Security Automation:** Automated `.eml` header/attachment parsing (`soc_ioc_triage.py`), SHA-256 hashing, IOC defanging, local threat-intelligence enrichment, and JSON Tier 2 escalation artifacts.
* **Incident Response & Endpoint Containment:** PowerShell process termination, Windows `hosts` DNS sinkholing, Windows Defender Firewall C2 isolation, `C:\IR_Quarantine` artifact preservation, and persistence auditing.
* **Windows & Active Directory Security:** Windows Server 2025 Domain Controller administration, Sysmon configuration & noise reduction, File Integrity Monitoring (`syscheck`), and CIS Benchmark hardening.
* **Threat Hunting & Adversary Simulation:** DQL threat hunting, MITRE ATT&CK mapping, Impacket suite, Evil-WinRM, and PowerShell post-exploitation telemetry.
