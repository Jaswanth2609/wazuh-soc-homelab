# Building a Security Operations Center Homelab: Deploying Wazuh and Measuring Detection Coverage Against Simulated Attacks

> **Author:**  Jaswanth
> **Date:** October 2026
> **Status:** Ongoing (Phase 1 — initial 5-attack detection evaluation)

---

## 1. Abstract

This project demonstrates the design, deployment, and evaluation of a Security Operations Center (SOC) homelab built around **Wazuh**, an open-source Security Information and Event Management (SIEM) and Extended Detection and Response (XDR) platform. A three-VM virtualized environment was constructed to simulate a production SOC: a Wazuh server, a monitored Windows 10 endpoint (victim), and a Kali Linux machine (attacker). Five common attack techniques — SSH brute force, network port scanning, RDP brute force, credential dumping, and malware file dropping — were executed against the monitored endpoints. Wazuh successfully detected 3 of 5 attacks and produced partial telemetry for the remainder. Detection gaps were analyzed, and hardening recommendations are proposed. All configurations, attack scripts, and evidence are published in this repository for reproducibility.

---

## 2. Objectives

1. Deploy a functional SOC homelab using Wazuh (Manager + Indexer + Dashboard) on virtualized infrastructure (QEMU/KVM).
2. Enroll Windows and Linux endpoints as monitored agents.
3. Execute a series of controlled, simulated attacks against the monitored endpoints.
4. Evaluate Wazuh's detection coverage: which attacks generated alerts, at what severity, and which were missed.
5. Analyze detection gaps and propose improvements.
6. Document the process as a repeatable, evidence-backed lab report.

---

## 3. Environment

### 3.1 Lab Topology

```
 ┌──────────────────┐        Attacks         ┌──────────────────┐
 │   Kali Linux     │ ─────────────────────► │   Windows 10     │
 │   Attacker       │                        │   Victim         │
 │   40 GB          │  Self-targeted attacks │   40 GB          │
 │                  │ ◄──────┐               │                  │
 └──────┬───────────┘        │               └──────┬───────────┘
        │                    │                      │
        │  Wazuh Agent       │                      │  Wazuh Agent
        │                    │                      │
        ▼                    │                      ▼
 ┌──────────────────────────────────────────────────────────────┐
 │                    Wazuh Server                              │
 │                    Ubuntu 22.04                               │
 │           Manager + Indexer + Dashboard                      │
 │                    50 GB                                      │
 │                                                              │
 │              Web Dashboard: https://<server-ip>              │
 └──────────────────────────────────────────────────────────────┘
```

### 3.2 Virtual Machines

| VM | OS | Disk | Role |
|---|---|---|---|
| wazuh-server | Ubuntu 22.04 LTS | 50 GB | Wazuh Manager, Indexer, Dashboard (all-in-one quickstart) |
| win10-victim | Windows 10 | 40 GB | Monitored endpoint (victim) |
| kali-attacker | Kali Linux | 40 GB | Attack machine + monitored agent |

All VMs run on QEMU/KVM on a 512 GB host with 16 GB RAM, on an isolated NAT network.

### 3.3 Platform Setup

- Wazuh installed via the official all-in-one quickstart installer (`wazuh-install.sh -a`), providing Manager, Indexer, and Dashboard on a single host.
- Wazuh agents deployed on the Windows 10 victim and the Kali machine; both enrolled and reporting **Active**.
- Windows process-creation auditing enabled (Event 4688 with command lines) to enrich endpoint telemetry.

**Setup evidence:**

- Kali agent configuration:

  ![Kali agent config (1/2)](screenshots/setup-kali-agent-config-1.png)

  ![Kali agent config (2/2)](screenshots/setup-kali-agent-config-2.png)

- Windows victim baseline:

  ![Windows 10 victim baseline](screenshots/setup-windows-victim-baseline.png)

---

## 4. Methodology

Each attack followed the same procedure:

1. **Prepare** — enable the required service on the victim (e.g., RDP) and verify network reachability from the attacker.
2. **Execute** — run the attack from Kali (or on the victim where the technique requires it, e.g. mimikatz).
3. **Observe** — monitor the Wazuh dashboard (Security events) with time-bounded filters and watch raw alerts (`/var/ossec/logs/alerts/alerts.json`) on the server.
4. **Record** — screenshot the attack commands, the resulting dashboard alerts, and the expanded alert detail view (rule ID, severity level, source IP).
5. **Verdict** — classify the result as **Detected**, **Partial**, or **Not Detected**.

---

## 5. Attack Simulations & Results

### 5.1 Attack 1 — SSH Brute Force (MITRE T1110.001)

**Command (Kali):**

```bash
hydra -l lab-user-does-not-exist -P /usr/share/wordlists/rockyou.txt -t 4 ssh://127.0.0.1
```

**Result — DETECTED**

Wazuh generated alerts for login attempts using a **non-existent user account** within seconds of the attempts beginning. Although the attacker machine rate-limited itself into connection errors (sshd `MaxStartups` protection), the initial authentication attempts were sufficient to trigger detection.

**Evidence:**

![Attacker commands](screenshots/attack1-kali-commands.png)

![Dashboard alerts](screenshots/attack1-dashboard-alerts.png)

![Non-existent user alert detail](screenshots/attack1-alert-nonexistent-user.png)

![Dashboard baseline (pre-attack)](screenshots/attack1-dashboard-before.png)

**Observation:** the sshd connection-throttling itself acted as a built-in mitigation, truncating the attack; the attempts that got through were still detected.

---

### 5.2 Attack 2 — Network Port Scan (MITRE T1046)

**Command (Kali):**

```bash
nmap -sS -sV -p- 192.168.100.81
```

**Result — NOT DETECTED (telemetry only)**

The Windows agent remained healthy and reporting, generating routine telemetry during the scan window (rule 60642 — Software Protection Service; rule 67027 — process creation, level 3), but **no rule correlated the burst of inbound connections into a scan alert**.

**Evidence:**

![Scan output (attacker)](screenshots/attack2-nmap-output.png)

![Stealth scan before attack](screenshots/attack2-stealth-scan-before.png)

![Victim scan report](screenshots/attack2-nmap-victim-report.png)

![Dashboard during attack (1/2)](screenshots/attack2-dashboard-during-scan.png)

![Dashboard during attack (2/2)](screenshots/attack2-dashboard-during-scan-2.png)

**Analysis:** Wazuh is a **host-based** platform: it analyzes OS-generated logs. An inbound TCP SYN scan that produces no login attempt or process creation leaves almost no trace in default Windows logging. Network scanning detection requires a network sensor or firewall logging (see section 7).

---

### 5.3 Attack 3 — RDP Brute Force (MITRE T1110.001)

**Command (Kali):**

```bash
hydra -l <winuser> -P /tmp/rdp-wordlist.txt -t 2 -w 3 rdp://192.168.100.81
```

**Result — DETECTED**

Remote Desktop was enabled on the victim, then a password brute force was launched from Kali. Wazuh surfaced a **flood of Windows Event 4625 (failed logon) alerts**, and the expanded alert detail clearly showed the **attacker's IP address and the targeted username** — full attribution.

**Evidence:**

![Attacker commands](screenshots/attack3-kali-commands.png)

![Dashboard failed-logon flood](screenshots/attack3-dashboard-4625-flood.png)

![Expanded alert (attacker details)](screenshots/attack3-alert-detail-attacker-ip.png)

**Observation:** Wazuh's higher-level brute-force *correlation* alert (aggregating multiple 4625s into one high-severity incident) did not fire within the test window; the individual failure alerts were the primary signal. Escalation tuning is noted as an improvement (section 7).

---

### 5.4 Attack 4 — Credential Dumping with Mimikatz (MITRE T1003)

**Command (on victim, as Administrator):**

```
mimikatz # privilege::debug
mimikatz # sekurlsa::logonpasswords
```

**Result — PARTIAL (process telemetry detected, no dedicated rule)**

Mimikatz was executed on the victim (with Defender real-time protection temporarily disabled to allow execution — in a hardened environment, Defender would have blocked it, which is itself a layered-detection finding). Wazuh captured the **mimikatz.exe process creation via Event 4688 (rule 67027)** including the full command line and the `data.win.system.message` field in the alert detail — proving endpoint process telemetry caught the attack tool even though no dedicated credential-dumping rule exists.

Event 4673 (Sensitive Privilege Use) did not appear, as that audit subcategory is **disabled by default** on Windows 10 — a detection-coverage observation.

**Evidence:**

![Attacker console (mimikatz commands)](screenshots/attack4-mimikatz-console.png)

![Dashboard alert](screenshots/attack4-dashboard-process-alert.png)

![Expanded process detail](screenshots/attack4-alert-detail-process.png)

---

### 5.5 Attack 5 — Malware File Drop / EICAR Test File (MITRE T1204.002)

**Command (victim, PowerShell as Admin):**

```powershell
Invoke-WebRequest -Uri "https://secure.eicar.org/eicar.com.txt" -OutFile C:\Windows\Temp\eicar.txt
```

**Result — DETECTED**

The industry-standard EICAR antivirus test file was dropped onto the victim's file system. Wazuh's **File Integrity Monitoring (syscheck)** flagged the new file, and the alert detail view displayed the **file path and its hash values** — enabling hash-based threat intelligence lookups (e.g. VirusTotal integration).

**Evidence:**

![Dashboard malware-hash alert](screenshots/attack5-dashboard-fim-hash.png)

---

## 6. Detection Coverage Summary

| # | Attack | MITRE ATT&CK | Wazuh Signal | Verdict |
|---|---|---|---|---|
| 1 | SSH brute force | T1110.001 | Non-existent user login alerts | Detected |
| 2 | Port scan | T1046 | Background telemetry only (60642, 67027) | Not detected |
| 3 | RDP brute force | T1110.001 | Event 4625 flood + attacker IP attribution | Detected |
| 4 | Credential dumping (mimikatz) | T1003 | Process creation telemetry (4688 / rule 67027) | Partial |
| 5 | Malware file drop (EICAR) | T1204.002 | FIM alert with file hash | Detected |

**Coverage: 3/5 detected (60%), 4/5 produced at least partial telemetry (80%).**

---

## 7. Gaps & Recommendations

| Gap Observed | Recommendation |
|---|---|
| Port scan completely unalerted (Attack 2) | Deploy **Suricata** as a network sensor integrated with Wazuh, or enable Windows Firewall drop-packet logging with custom Wazuh rules for connection bursts |
| No dedicated credential-dumping detection (Attack 4) | Deploy **Sysmon** with a community configuration (e.g. SwiftOnSecurity) for deeper process/lsass-access telemetry; write custom Wazuh rules for lsass access and known tool signatures |
| Event 4673 not logged | Enable "Sensitive Privilege Use" audit subcategory: `auditpol /set /subcategory:"Sensitive Privilege Use" /success:enable /failure:enable` |
| 4625 alerts fired individually without high-severity correlation (Attack 3) | Tune/create a custom Wazuh rule correlating N failed logons in a time window into a level-10 incident |
| File hash present but not automatically enriched | Integrate **VirusTotal** API for automatic hash reputation lookups |

---

## 8. Conclusion

A fully functional SOC homelab was built with Wazuh on commodity hardware and open-source tooling. Within roughly a weekend of effort, the platform demonstrated real detection value: authentication attacks (SSH/RDP brute force) and file-based indicators (EICAR drop) were detected with actionable detail, including attacker IP attribution. The identified gaps — network scanning blindness and lack of dedicated credential-dumping analytics — are realistic, well-understood limitations of host-based SIEM deployments and map directly to concrete improvements.

---

## 9. Reproducibility

All setup steps and attack commands are documented in this repository:

- `setup/` — server and agent installation steps
- `attacks/` — the exact commands used per attack
- `docs/screenshots/` — full evidence chain

**Legal note:** all activity was performed in an isolated, private virtual lab against systems owned by the author. No external systems were targeted.
