#!/bin/bash
# ============================================================
# Kali Linux Agent Setup
# VM: kali-attacker (192.168.100.204, 40 GB disk)
# Wazuh Manager: 192.168.100.179 (bercht-2009, v4.14.8)
# ============================================================
# WARNING: Run ONLY in an isolated lab environment you own.
# ============================================================

# Step 1: Import the Wazuh GPG key
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import && chmod 644 /usr/share/keyrings/wazuh.gpg

# Step 2: Add the Wazuh APT repository
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | tee /etc/apt/sources.list.d/wazuh.list

# Step 3: Install and enroll the Wazuh agent
sudo apt-get update
sudo WAZUH_MANAGER="192.168.100.179" apt-get install -y wazuh-agent

# Step 4: Configure real-time FIM on /etc/crontab inside /var/ossec/etc/ossec.conf
# Add inside <syscheck> ... </syscheck>:
#   <directories realtime="yes" report_changes="yes">/etc/crontab</directories>
# NOTE: Wait for wazuh-syscheckd to finish its initial baseline scan after
#       restarting wazuh-agent before testing real-time inotify alerts.

# Step 5: (Phase 3) Suricata v8.0.9 NIDS log forwarding
#   1. Install Suricata and configure HOME_NET: "[192.168.100.0/24]" in /etc/suricata/suricata.yaml
#   2. Copy suricata-local.rules to /etc/suricata/rules/local.rules and validate:
#      sudo suricata -T -c /etc/suricata/suricata.yaml -v
#      sudo systemctl enable --now suricata
#   3. Inside /var/ossec/etc/ossec.conf (within the single <ossec_config> block), add:
#      <localfile>
#        <log_format>json</log_format>
#        <location>/var/log/suricata/eve.json</location>
#      </localfile>

# Step 6: Enable, start, and verify the agent
sudo systemctl daemon-reload
sudo systemctl enable wazuh-agent
sudo systemctl start wazuh-agent
sudo systemctl status wazuh-agent
