# ============================================================
# Windows 10 Agent Setup
# VM: win10-victim (192.168.100.81, 40 GB disk)
# Wazuh Manager: 192.168.100.10
# ============================================================
# Run as Administrator in PowerShell.
# ============================================================

# Step 1: Download the Wazuh agent MSI installer
Invoke-WebRequest -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.7.0-1.msi" -OutFile "$env:TEMP\wazuh-agent.msi"

# Step 2: Install the agent with the manager IP
msiexec.exe /i "$env:TEMP\wazuh-agent.msi" /q WAZUH_MANAGER="192.168.100.10"

# Step 3: Start the Wazuh agent service
NET START Wazuh

# Step 4: Enable process creation auditing (Event 4688 with command lines)
# This enriches endpoint telemetry for process-based detections.
auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable

# Enable command-line logging in process creation events
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
