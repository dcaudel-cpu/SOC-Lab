# Guide 12: Automated IOC Enrichment & Alert Triage

This guide documents building a Python-based SOC Tier 1/Tier 2 triage and enrichment workflow inside the isolated VirtualBox lab (`192.168.56.0/24`). Picking up directly from the phishing investigation in **Guide 11**, it automates `.eml` indicator extraction, enriches suspicious IPs, domains, and SHA-256 hashes against threat intelligence feeds, filters benign administrative noise from high-confidence Wazuh alerts, and generates a structured Tier 2 triage artifact.

---

## 🎯 Objectives

* Build a reusable Python triage script (`soc_ioc_triage.py`) on Kali (`192.168.56.101`) to parse `.eml` headers, body URLs, and attachment SHA-256 hashes automatically.
* Enrich extracted IOCs against a local threat intelligence feed (`local_ti_feed.json`) while keeping the lab 100% Host-Only isolated.
* Separate benign administrative telemetry from confirmed intrusion events in **Wazuh SIEM** (`Win-DC01`) using structured false-positive validation criteria.
* Generate a clean JSON triage report (`triage_report_8841.json`) ready for Tier 2 escalation.

---

## 🛡️ Lab Safeguards & Isolation Rules

* **Zero External API Leakage:** All enrichment in this guide runs against a local threat-intel JSON feed (`local_ti_feed.json`) on Kali so simulated internal indicators (`Company.local`) never leave the Host-Only network (`192.168.56.0/24`).
* **Read-Only Alert Analysis:** The Python script reads `.eml` artifacts and exported/queried alert data without modifying active Wazuh rules (`100100–100105`) or `Win-DC01` firewall states from Guide 06.

---

## 🖥️ Step 1: Create a Local Threat Intelligence Feed

In `~/phishing-lab`, create a lightweight local threat intelligence feed (`local_ti_feed.json`) containing known malicious infrastructure alongside benign lab allowlist entries so your triage script can practice risk scoring and allowlist filtering:

```bash
cd ~/phishing-lab

cat << 'EOF' > ~/phishing-lab/local_ti_feed.json
{
  "malicious_ips": {
    "198.51.100.42": {
      "confidence": 95,
      "category": "Phishing Infrastructure / Credential Harvesting",
      "asn": "AS64496",
      "country": "RU",
      "first_seen": "2026-11-14"
    }
  },
  "malicious_domains": {
    "unverified-sender-99.xyz": {
      "confidence": 90,
      "category": "Disposable Phishing Relay",
      "domain_age_days": 3
    },
    "c2-update-check.company.local": {
      "confidence": 98,
      "category": "Simulated C2 Beacon Sinkhole",
      "domain_age_days": 1
    }
  },
  "malicious_hashes": {
    "a04f723dd67a132e3052109ece82c74a9558a893203dbf26b98b7225bfeca824": {
      "confidence": 99,
      "malware_family": "TrojanDownloader.Win32.BatchLure",
      "detection_ratio": "48/72"
    }
  },
  "allowlist_ips": [
    "192.168.56.10",
    "192.168.56.101"
  ]
}
EOF
```

---

## ⚙️ Step 2: Build & Run the Automated Python IOC Triage Script

Create `soc_ioc_triage.py` to parse `phish_lure_8841.eml` from Guide 11, validate `SPF`/`DMARC` headers, hash attachments, defang IOCs, score them against `local_ti_feed.json`, and output a structured SOC verdict:

```bash
cat << 'EOF' > ~/phishing-lab/soc_ioc_triage.py
#!/usr/bin/env python3
import email
import hashlib
import json
import re
from email import policy
from pathlib import Path

EML_PATH = Path("phish_lure_8841.eml")
TI_PATH = Path("local_ti_feed.json")

def defang(value: str) -> str:
    return value.replace("http://", "hxxp://").replace("https://", "hxxps://").replace(".", "[.]")

def analyze_eml(eml_file: Path, ti_file: Path) -> dict:
    ti = json.loads(ti_file.read_text())
    msg = email.message_from_bytes(eml_file.read_bytes(), policy=policy.default)

    auth_results = str(msg.get("Authentication-Results", ""))
    spf_fail = "spf=fail" in auth_results.lower()
    dmarc_fail = "dmarc=fail" in auth_results.lower()

    body_part = msg.get_body(preferencelist=("plain",))
    body_text = body_part.get_content() if body_part else ""

    raw_headers = "\n".join(f"{k}: {v}" for k, v in msg.items())
    ips = sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", raw_headers + "\n" + body_text)))
    urls = sorted(set(re.findall(r"https?://[^\s<>\"']+", body_text)))

    attachments = []
    for part in msg.iter_attachments():
        payload = part.get_payload(decode=True) or b""
        sha256 = hashlib.sha256(payload).hexdigest()
        ti_hit = ti["malicious_hashes"].get(sha256)
        attachments.append({
            "filename": part.get_filename(),
            "sha256": sha256,
            "ti_match": ti_hit or "Clean / Unknown"
        })

    enriched_ips = []
    for ip in ips:
        if ip in ti["allowlist_ips"]:
            status = "ALLOWLISTED (Internal Lab)"
        elif ip in ti["malicious_ips"]:
            status = ti["malicious_ips"][ip]
        else:
            status = "Unclassified"
        enriched_ips.append({"ioc": defang(ip), "enrichment": status})

    risk_score = 0
    if spf_fail: risk_score += 25
    if dmarc_fail: risk_score += 25
    if any(isinstance(x["enrichment"], dict) for x in enriched_ips): risk_score += 25
    if any(isinstance(a["ti_match"], dict) for a in attachments): risk_score += 25

    verdict = "TRUE POSITIVE - ESCALATE TO TIER 2" if risk_score >= 70 else "SUSPICIOUS - REVIEW"

    return {
        "subject": str(msg.get("Subject", "")),
        "from": str(msg.get("From", "")),
        "reply_to": str(msg.get("Reply-To", "")),
        "auth_checks": {"spf_fail": spf_fail, "dmarc_fail": dmarc_fail},
        "enriched_ips": enriched_ips,
        "defanged_urls": [defang(u) for u in urls],
        "attachments": attachments,
        "risk_score": f"{risk_score}/100",
        "verdict": verdict
    }

if __name__ == "__main__":
    report = analyze_eml(EML_PATH, TI_PATH)
    Path("triage_report_8841.json").write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))
EOF

chmod +x ~/phishing-lab/soc_ioc_triage.py
python3 ~/phishing-lab/soc_ioc_triage.py
```

> 📸 **Screenshot 1 — Automated Python IOC Enrichment Output:** Capture your Kali terminal displaying the JSON triage output (`risk_score: "100/100"`, `verdict: "TRUE POSITIVE - ESCALATE TO TIER 2"`, and the matched SHA-256 malware family).

---

## 🔍 Step 3: False-Positive Filtering & Wazuh Alert Triage

A core Tier 1 SOC responsibility is separating legitimate domain/admin activity on `Win-DC01` from true intrusion indicators before escalating.

Open **Wazuh Dashboard** (`https://192.168.56.101`) → **Threat Hunting → Events** and compare benign baseline noise against our enriched phishing telemetry:

```text
# 1. Benign Baseline Noise: Normal Windows SYSTEM service/process telemetry
agent.name: "Win-DC01" AND data.win.eventdata.user: "NT AUTHORITY\\SYSTEM"

# 2. High-Fidelity True Positive: User-context hidden PowerShell spawned via cmd.exe
agent.name: "Win-DC01" AND data.win.eventdata.commandLine: *-WindowStyle Hidden*
```

### SOC Alert Triage Decision Matrix

| Alert / Event Observed | Source / User Context | Enrichment & Context Check | Triage Disposition |
| :--- | :--- | :--- | :--- |
| **Routine `svchost.exe` / GPO task execution** | `NT AUTHORITY\SYSTEM` | Signed Windows binary; standard domain controller baseline (Guide 03) | **False Positive / Benign** — Close alert |
| **Wazuh Web UI session from `192.168.56.101`** | Kali analyst workstation | Allowlisted management IP in `local_ti_feed.json` | **Benign Admin Activity** — Close alert |
| **`cmd.exe` -> `powershell.exe -WindowStyle Hidden`** | `COMPANY\Administrator` | Spawned from `Downloads\Invoice_Q4_2026.bat` (`SHA-256` TI hit `99%`) | **True Positive (High)** — Escalate |
| **DNS query to `c2-update-check.company.local`** | `powershell.exe` (child PID) | Matches phishing script payload + TI sinkhole indicator (`98%`) | **True Positive (High)** — Escalate |

> 📸 **Screenshot 2 — Wazuh Alert Triage Comparison:** Capture the Wazuh Threat Hunting view showing filtered `Win-DC01` events distinguishing routine `SYSTEM` telemetry from the user-context hidden PowerShell execution.

---

## 📋 Step 4: Enriched Tier 2 Handoff Artifact (`triage_report_8841.json`)

Verify the generated JSON report on Kali so it can be attached directly to a case management ticket or SOAR workflow:

```bash
ls -lh ~/phishing-lab/triage_report_8841.json
```

> 📸 **Screenshot 3 — Saved JSON Triage Artifact:** Capture the terminal showing `triage_report_8841.json` saved alongside `phish_lure_8841.eml` in `~/phishing-lab`.

---

## 🔧 Troubleshooting & Lessons Learned

* **Missing `phish_lure_8841.eml`:** Ensure `soc_ioc_triage.py` is executed from inside `~/phishing-lab` where `phish_lure_8841.eml` was generated in Guide 11.
* **Extending to Live APIs:** In a connected enterprise SOC, `local_ti_feed.json` lookups in `soc_ioc_triage.py` can be swapped for `requests.get()` calls to the VirusTotal v3 (`/api/v3/files/{hash}`) and AbuseIPDB (`/api/v2/check`) REST APIs using an environment variable API key.
