# ============================================================
# Attack 10 — Registry Run-Key Persistence
# MITRE ATT&CK: T1547.001 (Boot or Logon Autostart Execution: Registry Run Keys)
# Target: win10-victim (192.168.100.81, elevated PowerShell)
#
# Built-in Alerts: Rule 92302 (Level 6 — sysmon_eid13_detections)
#                  Rule 92041 (Level 10 — sysmon_eid1_detections)
# Custom Alert:    Rule 100106 (Level 12 — if_group sysmon_eid13_detections|sysmon_event_13)
# Telemetry: Sysmon Event ID 13 (Registry value set)
# ============================================================
# WARNING: Run ONLY in an isolated lab environment you own.
# ============================================================

Get-Date -Format "yyyy-MM-dd HH:mm:ss zzz"

# Add benign Run-key persistence entry pointing to calc.exe
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "WazuhTestPersist" /t REG_SZ /d "C:\Windows\System32\calc.exe" /f

# Verify registry key
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "WazuhTestPersist"

# Cleanup after testing:
# reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "WazuhTestPersist" /f
