# ============================================================
# Windows 10 Agent Setup
# VM: win10-victim / DESKTOP-72VL7SS (192.168.100.81, 40 GB disk)
# Wazuh Manager: 192.168.100.179 (bercht-2009, v4.14.8)
# ============================================================
# Run as Administrator in PowerShell.
# ============================================================

# Step 1: Download and install the Wazuh agent MSI
# (Update version tag to match your Wazuh Manager 4.x release)
Invoke-WebRequest -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.8-1.msi" -OutFile "$env:TEMP\wazuh-agent.msi"
msiexec.exe /i "$env:TEMP\wazuh-agent.msi" /q WAZUH_MANAGER="192.168.100.179"

# Step 2: Start the Wazuh agent service
NET START Wazuh

# Step 3: Enable Windows Process Creation auditing (Event ID 4688 + full command lines)
auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f

# Step 4: Forward Sysmon EventChannel logs in C:\Program Files (x86)\ossec-agent\ossec.conf
# Add the following block inside <ossec_config>:
<#
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
#>
# Then install Sysmon with a community config (e.g., SwiftOnSecurity) and restart Wazuh:
# Restart-Service WazuhSvc
