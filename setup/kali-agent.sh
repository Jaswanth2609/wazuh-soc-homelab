#!/bin/bash
# ============================================================
# Kali Linux Agent Setup
# VM: kali-attacker (192.168.100.204, 40 GB disk)
# Wazuh Manager: 192.168.100.10
# ============================================================
# WARNING: Run ONLY in an isolated lab environment you own.
# ============================================================

# Step 1: Import the Wazuh GPG key
curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import && chmod 644 /usr/share/keyrings/wazuh.gpg

# Step 2: Add the Wazuh repository
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" | tee /etc/apt/sources.list.d/wazuh.list

# Step 3: Install the Wazuh agent
sudo apt-get update
sudo WAZUH_MANAGER="192.168.100.10" apt-get install -y wazuh-agent

# Step 4: Enable and start the agent
sudo systemctl daemon-reload
sudo systemctl enable wazuh-agent
sudo systemctl start wazuh-agent

# Step 5: Verify the agent is running
sudo systemctl status wazuh-agent
