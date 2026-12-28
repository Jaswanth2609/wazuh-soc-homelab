# Lab Architecture & Telemetry Pipeline

This document outlines the isolated QEMU/KVM Security Operations Center (SOC) homelab architecture spanning **Phase 1–2 (Host Telemetry)** and **Phase 3 (Suricata v8.0.9 NIDS)**.

---

## 1. Network & Telemetry Architecture

```mermaid
flowchart LR
    subgraph HostLayer["Host & Network Endpoints (QEMU/KVM 192.168.100.0/24)"]
        W["win10-victim (192.168.100.81)<br/>• Windows Security Events (4688, 4720, 4625)<br/>• Sysmon (Event ID 13, Event ID 3)<br/>• wazuh-agent"]
        K["kali-attacker (192.168.100.204)<br/>• Attack Tools (nmap, smbclient, HTTP server)<br/>• Wazuh FIM (/etc/crontab)<br/>• Suricata v8.0.9 NIDS (eve.json)<br/>• wazuh-agent"]
    end

    subgraph NetworkFlow["Simulated Traffic"]
        N1["Attack 12: Nmap SMB Scan (:445) + smbclient"]
        N2["Attack 11: HTTP C2 Beacon (GET /beacon :80) & certutil download"]
    end

    subgraph SIEM["Wazuh SOC Server (bercht-2009 | 192.168.100.179)"]
        M["wazuh-manager (Port 1514/tcp)<br/>• local_rules.xml (100100–100110)<br/>• Built-in Suricata decoder (Rule 86601)"]
        I["wazuh-indexer"]
        D["wazuh-dashboard (https://192.168.100.179)"]
    end

    K --> N1 --> W
    W --> N2 --> K
    W -->|"Agent Logs (1514/tcp)"| M
    K -->|"FIM + Suricata eve.json (1514/tcp)"| M
    M --> I --> D
```

> **Note:** Phase 1 setup screenshots reflect an earlier DHCP IP (`192.168.100.10`). All Phase 2/3 activity runs against `bercht-2009` at `192.168.100.179` (`https://192.168.100.179`, self-signed certificate).

---

## 2. Virtual Machine Inventory

| Hostname / VM | OS | IP Address | Disk | Role |
| :--- | :--- | :--- | :--- | :--- |
| `bercht-2009` | Ubuntu 22.04 | `192.168.100.179` | 50 GB | Wazuh `v4.14.8` Manager, Indexer & Dashboard |
| `win10-victim` (`DESKTOP-72VL7SS`) | Windows 10 | `192.168.100.81` | 40 GB | Primary victim endpoint (monitored agent) |
| `kali-attacker` (`bercht`) | Kali Linux | `192.168.100.204` | 40 GB | Attacker host, Linux agent & PoC Suricata `v8.0.9` NIDS sensor |

---

## 3. Telemetry Channels

| Endpoint | Source / Channel | Key Events / Paths | Purpose |
| :--- | :--- | :--- | :--- |
| `win10-victim` | Windows Security EventChannel | `4688` (cmdlines), `4720`, `4625` | Process execution, account creation, failed logons |
| `win10-victim` | Sysmon Operational | Event ID `1`, `3`, `13` | Process, network, and Run-key persistence telemetry |
| `win10-victim` | Wazuh FIM (`syscheck`) | Temp/system paths | Malware drop & hash change detection (EICAR) |
| `kali-attacker` | Auth & System Logs | `sshd`, `sudo` | SSH brute force and privilege tracking |
| `kali-attacker` | Wazuh FIM (`realtime="yes"`) | `/etc/crontab` | Real-time persistence tampering detection |
| `kali-attacker` | Suricata `v8.0.9` (`AF_PACKET`) | `/var/log/suricata/eve.json` | Network IDS alerts ingested as JSON (`Rule 86601`) |

---

## 4. Custom Detection Rules

### Wazuh Host Rules ([`local_rules.xml`](local_rules.xml))

| Rule ID | Parent / Group | Level | MITRE | Target |
| :--- | :--- | :---: | :--- | :--- |
| `100100` | Sysmon EID `1` | **12** | `T1003` | Mimikatz execution (Attack 4 remediation) |
| `100101` | `67027` (`4688`) | **12** | `T1003` | Credential-dumping command lines (Attack 4) |
| `100103` | `67027` (`4688`) | **12** | `T1059.001` | Encoded PowerShell (Attack 6) |
| `100104` | `67027` (`4688`) | **10** | `T1053.005` | `schtasks /create` persistence (Attack 7) |
| `100105` | `67027` (`4688`) | **10** | `T1136.001` | `net`/`net1 user ... /add` (Attack 9) |
| `100106` | Sysmon EID `13` | **12** | `T1547.001` | Registry Run-key persistence (Attack 10) |
| `100109` | `67027` (`4688`) | **12** | `T1105` | `certutil.exe` HTTP download (Attack 11b) |
| `100110` | `60122` (`4625`) | **10** | `T1021.002` *(attempted)*, `T1135` | Any failed Windows network logon (`4625`, Type `3`) — triggered by Attack 12; not SMB-specific or lateral movement |

### Suricata NIDS Signatures ([`suricata-local.rules`](suricata-local.rules))

| SID | Protocol & Flow | Wazuh Rule | Level | Target |
| :--- | :--- | :---: | :---: | :--- |
| `1000001` | `tcp 192.168.100.204:any → 192.168.100.81:445` (SYN, 1/30s) | `86601` | **3** | Nmap SMB port 445 scan (Attack 12) |
| `1000002` | `http 192.168.100.81:any → 192.168.100.204:80` (`GET /beacon`, 1/10s) | `86601` | **3** | HTTP C2 beacon (Attack 11a) |

---

## 5. Setup Scripts & Baseline Evidence

- Scripts: [`wazuh-server.sh`](wazuh-server.sh) · [`windows-agent.ps1`](windows-agent.ps1) · [`kali-agent.sh`](kali-agent.sh) · [`local_rules.xml`](local_rules.xml) · [`suricata-local.rules`](suricata-local.rules)
- Screenshots: [Kali config 1/2](../screenshots/setup-kali-agent-config-1.png) · [Kali config 2/2](../screenshots/setup-kali-agent-config-2.png) · [Win10 baseline](../screenshots/setup-windows-victim-baseline.png)
