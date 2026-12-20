# Guide 01: Lab Architecture & Virtual Network Setup

This guide documents building the foundational SOC & Threat Detection homelab infrastructure in Oracle VirtualBox, configuring isolated inter-VM networking (`192.168.56.0/24`), deploying an all-in-one Wazuh SIEM/XDR server (`v4.14.11`) on Kali Linux, and performing an offline agent enrollment for the Windows Server 2025 endpoint (`Win-DC01` / `Company.local`).

## 🎯 Objectives
* **Isolate virtual machines on a dedicated hypervisor network (`192.168.56.0/24`)** so adversary simulations (`nmap`, `netexec`, `smbclient`, `msfvenom`) and telemetry remain contained within the lab environment.
* **Allocate appropriate compute resources** for stable SIEM indexing and endpoint monitoring.
* **Deploy and configure an all-in-one Wazuh Manager, Indexer, and Dashboard** on Kali Linux.
* **Enroll the Windows endpoint (`Win-DC01`) offline** by hosting the Wazuh Agent MSI installer locally over HTTP, preparing the host for Active Directory (`Company.local`) and Sysmon instrumentation in subsequent guides.

---

## 🏗️ Step 1: Lab Architecture & Resource Allocation

All virtual machines run inside Oracle VirtualBox on an isolated Host-Only Network (`192.168.56.0/24`) with clean baseline snapshots saved prior to testing:

| VM Hostname | Role | Operating System | RAM Allocated | Network Configuration |
| :--- | :--- | :--- | :--- | :--- |
| **SIEM Server & Red Team Node** | `kali` (Kali Linux) | 6 GB | Host-Only (`192.168.56.101`) + Temporary NAT (for package downloads) | Wazuh Manager, Indexer & Dashboard (`v4.14.11`), `nmap`, `netexec`, `smbclient`, `msfvenom` |
| **Domain Controller / Monitored Endpoint** | `Win-DC01` (Windows Server 2025) | 4 GB | Host-Only (`192.168.56.10`) | Active Directory (`Company.local`), DNS, Wazuh Agent, Microsoft Sysmon |

### Network & Snapshot Setup
1. **Configure VirtualBox Network Adapters:**
   * **`kali`:** Set **Adapter 1** to **NAT** temporarily to download Wazuh packages, then switch back to **Host-Only Adapter** (`192.168.56.0/24`).
   * **`Win-DC01`:** Keep **Adapter 1** strictly on **Host-Only Adapter** (`192.168.56.0/24`) matching the exact same VirtualBox Host-Only adapter name as `kali`.
2. **Verify Static IP Addressing:**
   * Confirm `kali` holds `192.168.56.101` (`ip -br a`) and `Win-DC01` holds `192.168.56.10` (`ipconfig`).
3. **Capture Clean Baseline Snapshots:**
   * Capture a fresh snapshot immediately after OS configuration and prior to agent enrollment so the lab can be rolled back cleanly after offensive testing.

> <img width="1568" height="268" alt="Kali IP Configuration" src="https://github.com/user-attachments/assets/cee253f5-b7b5-4f90-8d74-05148ca10acf" />
>
> <img width="1572" height="407" alt="Win-DC01 IP Configuration" src="https://github.com/user-attachments/assets/e157661f-e1bb-4e10-a11b-1abbe7fc1255" />
>
> <img width="969" height="624" alt="VirtualBox Host-Only Adapter Settings" src="https://github.com/user-attachments/assets/3500c73a-05d5-45e1-93ae-3bf55541fa7a" />

---

## 🛡️ Step 2: Install Wazuh All-in-One on Kali Linux

1. **Enable temporary internet access (NAT) on Kali:**
   ```bash
   sudo nmcli con mod "Wired connection 1" ipv4.method auto ipv4.addresses ""
   sudo nmcli con up "Wired connection 1"
   ```

2. **Download and run the official Wazuh Installation Assistant:**
   ```bash
   cd ~
   curl -fLO https://wazuh.com
   sudo bash ./wazuh-install.sh -a -i
   ```
   *(Note: The `-i` flag ignores OS compatibility checks so the installer runs on Kali Linux.)*

3. **Save or update generated credentials:** Record the initial `admin` password printed at the end of the script (or extract it from `wazuh-install-files.tar`):
   ```bash
   sudo tar -O -xvf wazuh-install-files.tar wazuh-install-files/wazuh-passwords.txt
   ```
   *(Optional: Reset the `admin` password offline at any time using the built-in password tool:)*
   ```bash
   sudo bash /usr/share/wazuh-indexer/plugins/opensearch-security/tools/wazuh-passwords-tool.sh -u admin -p 'YourNewStrongPassword123!'
   ```

> <img width="1425" height="1104" alt="Wazuh All-in-One Installation Output" src="https://github.com/user-attachments/assets/45959978-28ec-4916-9b92-2e0455f56989" />
>
> <img width="1581" height="315" alt="Wazuh Admin Password Reset" src="https://github.com/user-attachments/assets/4b87e396-7ae3-4c28-bb85-4ee9be1186e1" />

4. **Enable Wazuh services to start automatically on boot:**
   ```bash
   sudo systemctl enable --now wazuh-manager wazuh-indexer wazuh-dashboard
   sudo systemctl status wazuh-manager
   ```

5. **Verify dashboard access:** Open a browser on Kali and navigate to `https://localhost` (or `https://192.168.56.101`), logging in with the `admin` account to confirm the Wazuh web interface loads cleanly.

> <img width="1705" height="730" alt="Wazuh Web Dashboard Login" src="https://github.com/user-attachments/assets/1c2faf41-0b59-4123-a3f7-1fd3539800be" />

---

## 📦 Step 3: Offline Windows Agent Enrollment

Because `Win-DC01` is isolated from the external internet, the Wazuh Windows Agent installer is staged on Kali while NAT is active, then transferred over the Host-Only network:

1. **Stage the Windows Agent MSI on Kali (while NAT is still enabled):**
   ```bash
   mkdir -p ~/wazuh-agent && cd ~/wazuh-agent
   curl -fL -o wazuh-agent.msi https://wazuh.com
   ls -lh ~/wazuh-agent/wazuh-agent.msi
   ```

2. **Switch Kali back to Host-Only isolation & restore static IP (`192.168.56.101`):**
   * In VirtualBox, switch **Adapter 1** back to **Host-Only Adapter**, then run:
     ```bash
     sudo nmcli con mod "Wired connection 1" ipv4.addresses 192.168.56.101/24 ipv4.method manual
     sudo nmcli con up "Wired connection 1"
     ip -br a
     ```

3. **Serve the installer over HTTP from Kali:**
   ```bash
   cd ~/wazuh-agent
   python3 -m http.server 8000
   ```

4. **Download and install the agent on `Win-DC01`:** Open **PowerShell as Administrator** on `Win-DC01` and run:
   ```powershell
   $ip = "192.168.56.101"
   $port = "8000"
   $file = "wazuh-agent.msi"
   Invoke-WebRequest -Uri "http://${ip}:${port}/${file}" -OutFile "C:\wazuh-agent.msi"

   msiexec.exe /i C:\wazuh-agent.msi /q WAZUH_MANAGER="192.168.56.101" WAZUH_AGENT_NAME="Win-DC01"
   Start-Sleep -Seconds 15
   NET START WazuhSvc
   ```

> <img width="1585" height="334" alt="Kali Python HTTP Server Staging" src="https://github.com/user-attachments/assets/a02f35c4-ea74-4630-868b-bcaa99c7be9e" />
>
> <img width="1604" height="457" alt="Win-DC01 Offline Agent Installation" src="https://github.com/user-attachments/assets/888f0e88-0b98-421c-93f0-099cc5775b31" />

5. **Verify active connection:** Check the **Agents** tab in the Wazuh Dashboard (or run `sudo /var/ossec/bin/agent_control -l` on Kali) to confirm `Win-DC01` (`192.168.56.10`) reports as **Active**.

> <img width="1692" height="685" alt="Wazuh Dashboard Active Agent Verification" src="https://github.com/user-attachments/assets/a5251ce7-0ba1-4dfd-b466-5e5bcf890f7e" />

---

## 🔧 Troubleshooting & Lessons Learned

* **NetworkManager (`nmcli`) vs. Legacy `dhclient`:** Modern Kali Linux uses `NetworkManager` (`nmcli`) rather than `dhclient`. When toggling between NAT (DHCP) and Host-Only (static IP), update `ipv4.method` (`auto` vs. `manual`) on `"Wired connection 1"` and verify with `ip -br a`.
* **Matching VirtualBox Host-Only Virtual Switches:** Both `kali` and `Win-DC01` must be attached to the exact same Host-Only adapter name in VirtualBox; otherwise, ARP requests fail with `Destination Host Unreachable`.
* **Service Startup After VM Reboot:** If `Win-DC01` logs `Unable to connect to '192.168.56.101:1514/tcp': No connection could be made because the target machine actively refused it`, verify that `wazuh-manager` is running on Kali (`sudo systemctl start wazuh-manager`) and bound to `0.0.0.0:1514`.


