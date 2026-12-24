#!/bin/bash
# ============================================================
# Wazuh Server Setup — Ubuntu (All-in-One)
# Host: bercht-2009 (192.168.100.179, 50 GB disk)
# Version: Wazuh v4.14.8 (Manager + Indexer + Dashboard)
# ============================================================
# WARNING: Run ONLY in an isolated lab environment you own.
# ============================================================

# 1. Update system packages
sudo apt-get update && sudo apt-get upgrade -y

# 2. Install Wazuh all-in-one via official quickstart script
#    (Update version URL to match desired 4.x release)
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
sudo bash wazuh-install.sh -a

# Save the generated admin credentials shown at completion.
# Dashboard URL: https://192.168.100.179

# 3. Verify core services
sudo systemctl status wazuh-manager
sudo systemctl status wazuh-indexer
sudo systemctl status wazuh-dashboard

# 4. Deploy custom detection rules from local_rules.xml
# sudo cp local_rules.xml /var/ossec/etc/rules/local_rules.xml
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager

# 5. Hygiene check: ensure logall_json stays disabled after debugging
#    (Enabled temporarily only during Attack 11 Sysmon EID 3 investigation)
grep -E "logall(_json)?" /var/ossec/etc/ossec.conf
