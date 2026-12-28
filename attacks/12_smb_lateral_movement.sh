#!/bin/bash
# ============================================================
# Attack 12 — SMB Lateral Movement & Share Enumeration
# MITRE ATT&CK: T1021.002 (SMB/Windows Admin Shares)
#               T1135 (Network Share Discovery)
# Source -> Target: kali-attacker (192.168.100.204) -> win10-victim (192.168.100.81)
#
# Custom Alert: Rule 100110 (Level 10 — if_sid 60122 / any Event 4625, Logon Type 3; not SMB-specific)
# ============================================================
# WARNING: Run ONLY in an isolated lab environment you own.
# ============================================================

# 1. Enumerate SMB service and shares on TCP/445
nmap -p 445 --script smb-enum-shares 192.168.100.81

# 2. Attempt anonymous and invalid-credential access to administrative shares
smbclient -L //192.168.100.81 -N
smbclient //192.168.100.81/ADMIN\$ -U bercht%WrongPass123! -c "exit"
smbclient //192.168.100.81/ADMIN\$ -U Administrator%WrongPass123! -c "exit"
smbclient //192.168.100.81/C\$ -U backdoor%WrongPass123! -c "exit"
