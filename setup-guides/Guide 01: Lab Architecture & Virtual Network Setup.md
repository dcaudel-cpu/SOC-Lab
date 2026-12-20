# Guide 01: VirtualBox Isolation & Wazuh SIEM Deployment

This guide documents building the foundational homelab infrastructure in Oracle VirtualBox, configuring isolated inter-VM networking, deploying an all-in-one Wazuh SIEM/XDR server on Kali Linux, and performing an offline agent enrollment for the Windows endpoint (`Win-DC01`).

## 🎯 Objectives
* **Configure isolated VirtualBox networking (`192.168.56.0/24`)** so attack simulations and telemetry remain contained within the lab environment.
* **Allocate appropriate compute resources** for stable SIEM indexing and endpoint monitoring.
* **Deploy the Wazuh Manager, Indexer, and Dashboard** on Kali Linux.
* **Enroll the Windows endpoint offline** by hosting the Wazuh Agent MSI installer locally over HTTP.

---

## 🖥️ Step 1: VirtualBox Architecture & Resource Allocation

To keep the Wazuh Indexer and Dashboard responsive while running live endpoint telemetry, resources are split across two virtual machines connected via a **Host-Only / Internal Network** adapter:

| VM Hostname | Role | Operating System | RAM Allocated | Network Configuration |
| :--- | :--- | :--- | :--- | :--- |
| **`kali`** | SIEM Server & Red Team Node | Kali Linux | 6 GB | Host-Only (`192.168.56.101`) + Temporary NAT (for package downloads) |
| **`Win-DC01`** | Monitored Endpoint | Windows Server 2025 | 4 GB | Host-Only (`192.168.56.10`) |

### Network & Snapshot Setup
1. **Configure VirtualBox Network Adapters:**
   * **`kali`:** Set **Adapter 1** to **Host-Only Adapter** (`vboxnet0` / `192.168.56.0/24`). Temporarily enable **Adapter 2** as **NAT** to download Wazuh packages.
   * **`Win-DC01`:** Set **Adapter 1** to **Host-Only Adapter** (`vboxnet0` / `192.168.56.0/24`) with no internet-facing adapter attached.
2. **Verify Static IP Addressing:**
   * Confirm `kali` holds `192.168.56.101` (`ip -br a`) and `Win-DC01` holds `192.168.56.10` (`ipconfig`).
3. **Capture Clean Baseline Snapshots:**
   * Take a fresh snapshot of both VMs immediately after OS configuration and prior to agent enrollment so the lab can be rolled back cleanly after testing.

> 📸 **[SCREENSHOT PLACEHOLDER 1: VirtualBox Network Settings & `ip -br a` / `ipconfig` Output]**
> *(Capture VirtualBox Host-Only adapter settings alongside terminal verification of `192.168.56.101` and `192.168.56.10`.)*

---

## 🛡️ Step 2: Install Wazuh All-in-One on Kali Linux

1. **Download and run the official Wazuh Installation Assistant** on Kali Linux (with temporary NAT enabled for internet access):
   ```bash
   curl -fLO https://wazuh.com
   sudo bash ./wazuh-install.sh -a -i

