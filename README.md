# Wazuh SOC Homelab (Phase 1–3)

**An isolated QEMU/KVM Security Operations Center (SOC) homelab combining host telemetry (Windows EventChannel, Sysmon, real-time FIM) and network IDS (Suricata v8.0.9) inside Wazuh v4.14.8.**

![Wazuh](https://img.shields.io/badge/Wazuh-4.14.8-3C91E6?style=for-the-badge&logo=wazuh&logoColor=white)
![Suricata](https://img.shields.io/badge/Suricata-8.0.9_NIDS-E6522C?style=for-the-badge)
![Kali Linux](https://img.shields.io/badge/Kali_Linux-Attacker_%2B_Sensor-557C94?style=for-the-badge&logo=kalilinux&logoColor=white)
![Windows 10](https://img.shields.io/badge/Windows_10-Victim-0078D4?style=for-the-badge&logo=windows&logoColor=white)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE_ATT%26CK-Mapped-E34F26?style=for-the-badge)

---

## Featured Phase 3 Result — Suricata NIDS Correlated in Wazuh (`Rule 86601`)

> Suricata `v8.0.9` signatures `sid:1000001` (Attack 12 Nmap SMB `:445` scan) and `sid:1000002` (Attack 11a HTTP C2 `GET /beacon`) forwarded via `eve.json` and surfaced live in Wazuh Threat Hunting.

![Suricata Rule 86601 alerts in Wazuh Dashboard](screenshots/phase3-suricata-dashboard-rule-86601.png)

---

## Coverage Snapshot

| Layer | Coverage | Highlights |
| :--- | :---: | :--- |
| **Host Telemetry** (Phase 1–2) | **11 / 12** (`91.7%`) — counts Attack 11 via replacement `certutil` (`11b`); HTTP beacon (`11a`) was missed on host | SSH/RDP brute force, Mimikatz (`100100`/`100101`), EICAR FIM, encoded PowerShell (`100103`), `schtasks` (`100104`), crontab FIM (`550`), local account (`100105`), Run-key Sysmon `13` (`100106`), `certutil` (`100109`), failed network logon `4625` Type `3` (`100110`) |
| **Network IDS** (Phase 3) | **2 / 2** SIDs verified | Suricata `v8.0.9` `eve.json` → Rule `86601`: closes Attack 11a HTTP C2 beacon gap (`sid:1000002`) + adds Attack 12 SMB scan wire detection (`sid:1000001`) |

---

## Architecture Overview

```text
win10-victim (192.168.100.81)  ──► Event 4688/4720/4625, Sysmon (1/3/13), FIM ──┐
                                                                                 ├──► bercht-2009 (192.168.100.179)
kali-attacker (192.168.100.204) ──► FIM (/etc/crontab) + Suricata eve.json    ──┘    Wazuh v4.14.8 (1514/tcp)
```

Full Mermaid diagram, VM specs, and rule tables: **[`setup-and-lab-architecture/architecture.md`](setup-and-lab-architecture/architecture.md)**.

---

## Repository Structure

```text
wazuh-soc-homelab/
├── README.md                              # Overview & coverage snapshot
├── report/
│   └── report.md                          # Full Phase 1–3 report, IR walkthrough, triage & limitations
├── setup-and-lab-architecture/
│   ├── architecture.md                    # Mermaid diagram, VM inventory & rules reference
│   ├── local_rules.xml                    # Custom Wazuh rules (100100–100110)
│   ├── suricata-local.rules               # Custom Suricata NIDS signatures (sid:1000001–1000002)
│   ├── wazuh-server.sh                    # Wazuh server setup & validation
│   ├── windows-agent.ps1                  # Windows agent, 4688 & Sysmon config
│   └── kali-agent.sh                      # Kali agent, real-time FIM & Suricata eve.json ingestion
├── attacks/                               # Reproducible attack scripts (Attacks 1–12)
└── screenshots/                           # Evidence archive (42 PNG screenshots)
```

## Quick Links

- **[Full SOC Report (Phase 1–3)](report/report.md)** — Host + network matrix, Suricata verification, incident walkthrough, triage tiers, and limitations
- **[Architecture & Telemetry](setup-and-lab-architecture/architecture.md)** — Mermaid diagram & config details
- **[Custom Wazuh Rules](setup-and-lab-architecture/local_rules.xml)** · **[Suricata Rules](setup-and-lab-architecture/suricata-local.rules)**
- **[Attack Scripts](attacks/)** · **[Screenshots (42 PNGs)](screenshots/)**

---

## Disclaimer

> All tests were conducted strictly inside an **isolated, private virtual lab** on systems owned by the author. **No external systems were targeted.**

**Author:** Jaswanth · **Last Updated:** December 2026
