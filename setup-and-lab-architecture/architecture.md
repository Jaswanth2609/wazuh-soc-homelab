# Lab Architecture & Telemetry Pipeline

This document details the virtualized Security Operations Center (SOC) homelab architecture, host specifications, telemetry channels, and custom detection rule framework deployed across Phase 1 and Phase 2.

---

## 1. Network Topology

```mermaid
flowchart LR
    subgraph NAT["Isolated QEMU/KVM NAT Subnet (192.168.100.0/24)"]
        KALI["kali-attacker<br/>Kali Linux · 192.168.100.204<br/>Attacker + Monitored Agent"]
        WIN["win10-victim (DESKTOP-72VL7SS)<br/>Windows 10 · 192.168.100.81<br/>Monitored Endpoint"]
        WAZUH["bercht-2009 (wazuh-server)<br/>Ubuntu · 192.168.100.179<br/>Wazuh v4.14.8 All-in-One"]
    end

    KALI -->|"Simulated Attacks<br/>(Nmap, RDP, HTTP, SMB)"| WIN
    KALI -->|"Wazuh Agent + FIM<br/>(syscheck realtime)"| WAZUH
    WIN -->|"Wazuh Agent<br/>(Event 4688/4720/4625 + Sysmon)"| WAZUH
```

> **Note:** Phase 1 initial setup screenshots show the earlier DHCP address `192.168.100.10`; in Phase 2, the Wazuh server operates on `192.168.100.179` (`bercht-2009`, Wazuh `v4.14.8`).

---

## 2. Virtual Machine Inventory

| Hostname / VM | Operating System | IP Address | Disk | Role |
| :--- | :--- | :--- | :--- | :--- |
| `bercht-2009` (`wazuh-server`) | Ubuntu Linux | `192.168.100.179` | 50 GB | Wazuh Manager + Indexer + Dashboard (`v4.14.8`) |
| `win10-victim` (`DESKTOP-72VL7SS`) | Windows 10 | `192.168.100.81` | 40 GB | Primary victim endpoint (monitored agent) |
| `kali-attacker` | Kali Linux | `192.168.100.204` | 40 GB | Attacker host + monitored Linux agent |

- **Hypervisor:** QEMU/KVM on a host with 16 GB RAM / 512 GB storage.
- **Network Isolation:** Isolated private NAT subnet — no external systems targeted.
- **Dashboard URL:** `https://192.168.100.179` (self-signed lab certificate).

---

## 3. Telemetry Channels

| Endpoint | Channel / Source | Key Events / Paths | Purpose |
| :--- | :--- | :--- | :--- |
| `win10-victim` | Windows Security EventChannel | `4688` (with command lines), `4720`, `4625` | Process execution, local account creation, failed network/RDP logons |
| `win10-victim` | `Microsoft-Windows-Sysmon/Operational` | Event ID `1` (process), `3` (network), `13` (registry) | Deep process, network, and Run-key persistence telemetry |
| `win10-victim` | Wazuh FIM (`syscheck`) | Monitored temp/system paths | File drop and hash change detection (e.g., EICAR) |
| `kali-attacker` | Auth & System Logs | `sshd`, `sudo` | SSH brute force and privilege escalation tracking |
| `kali-attacker` | Wazuh FIM (`syscheck`, `realtime="yes"`) | `/etc/crontab` | Real-time persistence tampering detection via `inotify` |

---

## 4. Custom Rules Summary (`/var/ossec/etc/rules/local_rules.xml`)

| Rule ID | Parent SID / Group | Level | MITRE ATT&CK | Detection Target |
| :--- | :--- | :---: | :--- | :--- |
| `100100` | Sysmon Event ID 1 | **12** | `T1003` | Mimikatz execution via Sysmon image path (Attack 4 remediation) |
| `100101` | `67027` (Event `4688`) | **12** | `T1003` | Credential-dumping command lines (Attack 4 remediation) |
| `100103` | `67027` (Event `4688`) | **12** | `T1059.001` | Encoded PowerShell (`-enc` / `-encodedcommand`) (Attack 6) |
| `100104` | `67027` (Event `4688`) | **10** | `T1053.005` | Scheduled task creation via `schtasks.exe` (Attack 7) |
| `100105` | `67027` (Event `4688`) | **10** | `T1136.001` | Local account creation via `net`/`net1 user ... /add` (Attack 9) |
| `100106` | `sysmon_eid13_detections\|sysmon_event_13` | **12** | `T1547.001` | Registry Run-key persistence modification (Attack 10) |
| `100107` / `100108` | Sysmon Event ID 3 | **3 / 12** | `T1071.001` | PowerShell HTTP C2 beacon (Attack 11a — documented `rule: null` case study) |
| `100109` | `67027` (Event `4688`) | **12** | `T1105` | Ingress tool transfer via `certutil.exe -urlcache` (Attack 11b) |
| `100110` | `60122` (Event `4625`) | **10** | `T1021.002`, `T1135` | Failed network logon (Logon Type `3`) from remote attacker IP (Attack 12) |

Full reference XML definitions are stored in [`local_rules.xml`](local_rules.xml).

---

## 5. Setup Evidence Archive

- [Kali Agent Configuration (1/2)](../screenshots/setup-kali-agent-config-1.png)
- [Kali Agent Configuration (2/2)](../screenshots/setup-kali-agent-config-2.png)
- [Windows 10 Victim Baseline](../screenshots/setup-windows-victim-baseline.png)

## 6. Deployment Scripts

- [`wazuh-server.sh`](wazuh-server.sh) — Wazuh server install, rule validation, and `logall_json` hygiene
- [`windows-agent.ps1`](windows-agent.ps1) — Windows agent enrollment, Event `4688` auditing, and Sysmon EventChannel snippet
- [`kali-agent.sh`](kali-agent.sh) — Kali Linux agent enrollment and real-time FIM config for `/etc/crontab`
