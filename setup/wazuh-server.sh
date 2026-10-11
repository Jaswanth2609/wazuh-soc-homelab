#!/bin/bash
# ============================================================
# Wazuh Server Setup — Ubuntu 22.04 (All-in-One)
# Installs: Wazuh Manager + Indexer + Dashboard
# VM: wazuh-server (192.168.100.10, 50 GB disk)
# ============================================================
# WARNING: Run ONLY in an isolated lab environment you own.
# ============================================================

# Update the system
sudo apt-get update && sudo apt-get upgrade -y

# Download and run the official Wazuh quickstart installer
curl -sO https://packages.wazuh.com/4.7/wazuh-install.sh
sudo bash wazuh-install.sh -a

# After installation completes, the script outputs:
# - Dashboard URL: https://192.168.100.10
# - Default credentials (admin / <generated-password>)
# Save these credentials — they are shown only once.

# Verify services are running
sudo systemctl status wazuh-manager
sudo systemctl status wazuh-indexer
sudo systemctl status wazuh-dashboard
