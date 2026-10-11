#!/bin/bash
# ============================================================
# Attack 1 — SSH Brute Force
# MITRE ATT&CK: T1110.001 (Brute Force: Password Guessing)
# Target: Kali localhost (self-targeted, SSH on 127.0.0.1)
# Expected Wazuh alerts: Non-existent user login attempts
# ============================================================
# WARNING: Run ONLY in an isolated lab environment you own.
# ============================================================

hydra -l lab-user-does-not-exist -P /usr/share/wordlists/rockyou.txt -t 4 ssh://127.0.0.1
