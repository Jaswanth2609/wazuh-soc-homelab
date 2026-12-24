#!/bin/bash
# ============================================================
# Attack 8 — Linux Crontab / FIM Persistence
# MITRE ATT&CK: T1053.003 (Scheduled Task/Job: Cron)
# Target: kali-attacker (192.168.100.204, local execution)
#
# Built-in Alert: Rule 550 (Level 7 — Integrity checksum changed)
#                 Rule 5402 (Level 3 — sudo command executed)
# Telemetry: Wazuh FIM / syscheck (realtime="yes") on /etc/crontab
# ============================================================
# WARNING: Run ONLY in an isolated lab environment you own.
# Note: Wait for wazuh-syscheckd initial baseline scan after agent
#       restart before modifying /etc/crontab.
# ============================================================

# Backup original crontab before modification
sudo cp /etc/crontab /etc/crontab.bak

# Append harmless persistence test markers
echo '# * * * * * root /bin/true # wazuh-attack8-test' | sudo tee -a /etc/crontab
echo '# wazuh-attack8-realtime-test' | sudo tee -a /etc/crontab

# Cleanup after testing:
# sudo mv /etc/crontab.bak /etc/crontab
