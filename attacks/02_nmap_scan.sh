#!/bin/bash
# ============================================================
# Attack 2 — Network Port Scan
# MITRE ATT&CK: T1046 (Network Service Discovery)
# Target: Windows 10 victim (192.168.100.81)
# Expected Wazuh alerts: None (host-based SIEM gap)
# Background telemetry only: rules 60642, 67027
# ============================================================
# WARNING: Run ONLY in an isolated lab environment you own.
# ============================================================

nmap -sS -sV -p- 192.168.100.81
