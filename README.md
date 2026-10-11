# Wazuh SOC Homelab — Phase 1

**A hands-on Security Operations Center homelab using Wazuh SIEM/XDR to detect simulated attacks against monitored endpoints.**

![Wazuh](https://img.shields.io/badge/Wazuh-4.x-3C91E6?style=for-the-badge&logo=wazuh&logoColor=white)
![Kali Linux](https://img.shields.io/badge/Kali_Linux-Attacker-557C94?style=for-the-badge&logo=kalilinux&logoColor=white)
![Windows 10](https://img.shields.io/badge/Windows_10-Victim-0078D4?style=for-the-badge&logo=windows&logoColor=white)
![QEMU/KVM](https://img.shields.io/badge/QEMU%2FKVM-Hypervisor-FF6600?style=for-the-badge&logo=qemu&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-Mapped-E34F26?style=for-the-badge)

---

## RDP Brute Force — Wazuh Dashboard (Attack 3)

> Event 4625 (failed logon) flood with attacker IP attribution — one of 3 fully detected attacks.

![RDP brute force detection — Event 4625 flood on Wazuh dashboard](docs/screenshots/attack3-dashboard-4625-flood.png)

---

## Architecture

| VM | OS | Disk | Role |
|---|---|---|---|
| `wazuh-server` | Ubuntu 22.04 LTS | 50 GB | Wazuh Manager + Indexer + Dashboard (all-in-one) |
| `win10-victim` | Windows 10 | 40 GB | Monitored endpoint (victim) |
| `kali-attacker` | Kali Linux | 40 GB | Attack machine + monitored agent |

- **Hypervisor:** QEMU/KVM on a 16 GB RAM / 512 GB storage host
- **Network:** Isolated NAT — no external systems targeted
- **Install method:** Official quickstart (`wazuh-install.sh -a`)
- **Agents:** Enrolled on Windows + Kali, both reporting **Active**
- **Auditing:** Windows Event 4688 (process creation with command lines) enabled

---

## Detection Coverage Results

| # | Attack | MITRE ATT&CK | Wazuh Signal | Verdict |
|---|---|---|---|---|
| 1 | SSH brute force | T1110.001 | Non-existent user login alerts | Detected |
| 2 | Port scan (Nmap) | T1046 | Background telemetry only (rules 60642, 67027) | Not detected |
| 3 | RDP brute force | T1110.001 | Event 4625 flood + attacker IP attribution | Detected |
| 4 | Credential dumping (Mimikatz) | T1003 | Process creation telemetry (Event 4688 / rule 67027) | Partial |
| 5 | Malware file drop (EICAR) | T1204.002 | FIM alert with file hash | Detected |

**Coverage: 3/5 detected (60%) — 4/5 produced at least partial telemetry (80%)**

---

## Repository Structure

```
wazuh-soc-homelab/
├── README.md
├── attacks/
│   ├── 01_ssh_bruteforce.sh
│   ├── 02_nmap_scan.sh
│   ├── 03_rdp_bruteforce.sh
│   ├── 04_mimikatz_commands.txt
│   └── 05_eicar_drop.ps1
├── setup/
│   ├── wazuh-server.sh
│   ├── windows-agent.ps1
│   └── kali-agent.sh
└── docs/
    ├── report.md
    └── screenshots/
        ├── attack1-kali-commands.png
        ├── attack1-dashboard-alerts.png
        ├── attack1-alert-nonexistent-user.png
        ├── attack1-dashboard-before.png
        ├── attack2-nmap-output.png
        ├── attack2-stealth-scan-before.png
        ├── attack2-nmap-victim-report.png
        ├── attack2-dashboard-during-scan.png
        ├── attack2-dashboard-during-scan-2.png
        ├── attack3-kali-commands.png
        ├── attack3-dashboard-4625-flood.png
        ├── attack3-alert-detail-attacker-ip.png
        ├── attack4-mimikatz-console.png
        ├── attack4-dashboard-process-alert.png
        ├── attack4-alert-detail-process.png
        ├── attack5-dashboard-fim-hash.png
        ├── setup-kali-agent-config-1.png
        ├── setup-kali-agent-config-2.png
        └── setup-windows-victim-baseline.png
```

---

## Documentation

- **[Full Lab Report](docs/report.md)** — Methodology, per-attack analysis, evidence, and gap analysis
- **[Screenshots](docs/screenshots/)** — Complete evidence chain for all 5 attacks and setup

---

## Lessons Learned

1. **Host-based SIEM has blind spots.** Wazuh analyzes OS logs — an inbound TCP SYN scan that produces no login attempt or process creation leaves almost no trace in default Windows logging.
2. **Default audit policies miss critical events.** Event 4673 (Sensitive Privilege Use) is disabled by default on Windows 10, leaving credential-dumping detection incomplete.
3. **Process telemetry is valuable even without dedicated rules.** Event 4688 captured Mimikatz execution with the full command line, proving that endpoint process logging catches attack tools even without signature-based rules.
4. **Correlation tuning matters.** Individual Event 4625 alerts fired for RDP brute force, but the higher-level brute-force correlation alert (aggregating failures into one high-severity incident) did not fire within the test window.

---

## Disclaimer

> All activity documented in this repository was performed in an **isolated, private virtual lab** against systems owned by the author. **No external systems were targeted.** Attack scripts are provided for educational reproducibility only — run them only in environments you own and control.

---

**Status:** Phase 1 — ongoing  
**Author:** Jaswanth  
**Date:** October 2026
