# Wazuh SOC Homelab — Phase 1 & Phase 2

**An end-to-end Security Operations Center (SOC) homelab using Wazuh SIEM/XDR, Sysmon, real-time FIM, and custom detection rules to simulate, detect, and remediate 12 MITRE ATT&CK techniques across Linux and Windows endpoints.**

![Wazuh](https://img.shields.io/badge/Wazuh-4.14.8-3C91E6?style=for-the-badge&logo=wazuh&logoColor=white)
![Kali Linux](https://img.shields.io/badge/Kali_Linux-Attacker-557C94?style=for-the-badge&logo=kalilinux&logoColor=white)
![Windows 10](https://img.shields.io/badge/Windows_10-Victim-0078D4?style=for-the-badge&logo=windows&logoColor=white)
![QEMU/KVM](https://img.shields.io/badge/QEMU%2FKVM-Hypervisor-FF6600?style=for-the-badge&logo=qemu&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-Mapped-E34F26?style=for-the-badge)
![Coverage](https://img.shields.io/badge/Coverage-11%2F12_(91.7%25)-2EA043?style=for-the-badge)

---

## Featured Detection — Ingress Tool Transfer via `certutil.exe` (Attack 11b)

> Custom Rule `100109` (Level `12`, MITRE `T1105`) flagging LOLBin HTTP payload downloads in real time from `win10-victim`.

![Ingress Tool Transfer detection — Rule 100109 on Wazuh dashboard](screenshots/attack11-dashboard-rule-100109.png)

---

## Repository Structure

```text
wazuh-soc-homelab/
├── README.md                              # Project overview & quick navigation
├── attacks/                               # Reproducible attack scripts (Attacks 1–12)
│   ├── 01_ssh_bruteforce.sh
│   ├── 02_nmap_scan.sh
│   ├── 03_rdp_bruteforce.sh
│   ├── 04_mimikatz_commands.txt           # Remediated in Phase 2 (Rules 100100/100101)
│   ├── 05_eicar_drop.ps1
│   ├── 06_encoded_powershell.ps1
│   ├── 07_scheduled_task_persistence.ps1
│   ├── 08_crontab_fim_persistence.sh
│   ├── 09_local_account_creation.ps1
│   ├── 10_registry_run_key.ps1
│   ├── 11a_c2_beacon_powershell.ps1       # Original blocked test (case study)
│   ├── 11b_certutil_download.ps1          # Replacement LOLBin transfer (T1105)
│   └── 12_smb_lateral_movement.sh
├── setup-and-lab-architecture/            # Topology, specs, setup scripts & custom XML rules
│   ├── architecture.md
│   ├── local_rules.xml
│   ├── wazuh-server.sh
│   ├── windows-agent.ps1
│   └── kali-agent.sh
├── report/                                # Executive SOC report (1 proof image per attack)
│   └── report.md
└── screenshots/                           # Full evidence archive (39 PNG screenshots)
```

---

## Quick Links

- **[Full SOC Detection Report](report/report.md)** — Attack matrix, commands, impact-if-undetected analysis, single proof per attack, Attack 11a troubleshooting case study, and cleanup checklist
- **[Setup & Lab Architecture](setup-and-lab-architecture/architecture.md)** — Mermaid network diagram, VM inventory, telemetry pipeline, and custom rules summary
- **[Custom Wazuh Rules](setup-and-lab-architecture/local_rules.xml)** — Reference XML definitions for Rules `100100`–`100110`
- **[Attack Scripts](attacks/)** — All 12 simulated attack playbooks (lab-only)
- **[Screenshots Archive](screenshots/)** — Complete collection of 39 dashboard, terminal, and endpoint screenshots

---

## Detection Coverage Snapshot

| Phase | Attacks Covered | Detected | Coverage |
| :--- | :--- | :---: | :---: |
| **Phase 1 Baseline** | Attacks 1–5 (SSH, Nmap, RDP, Mimikatz, EICAR) | 3 / 5 | 60.0% |
| **Phase 2 + Remediation** | Attack 4 Remediated + Attacks 6–12 (incl. 11b) | **11 / 12** | **91.7%** |

- **Remediated in Phase 2:** Attack 4 (Mimikatz / `T1003`) upgraded from generic Event `4688` noise (`67027`) to Level `12` alerts via custom Rules `100100` (Sysmon) and `100101` (Event `4688`).
- **Remaining Gap:** Attack 2 (Nmap SYN scan / `T1046`) — classic host-based SIEM blind spot requiring a network IDS sensor (e.g., Suricata).
- **Troubleshooting Highlight:** Attack 11a (`T1071.001`) exposed a Sysmon Event ID `3` `rule: null` decoding gap in `archives.json`; pivoted to LOLBin `certutil.exe` (`T1105`, Rule `100109`).

---

## Disclaimer

> All activity documented in this repository was conducted strictly in an **isolated, private virtual lab** against systems owned by the author. **No external systems were targeted.** Scripts are published solely for educational and defensive engineering purposes.

**Author:** Jaswanth · **Last Updated:** December 2026
