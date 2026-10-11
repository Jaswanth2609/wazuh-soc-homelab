# ============================================================
# Attack 5 — Malware File Drop (EICAR Test File)
# MITRE ATT&CK: T1204.002 (User Execution: Malicious File)
# Target: Windows 10 victim (run locally as Administrator)
# Expected Wazuh alerts: FIM (syscheck) alert with file hash
# ============================================================
# WARNING: Run ONLY in an isolated lab environment you own.
# ============================================================

Invoke-WebRequest -Uri "https://secure.eicar.org/eicar.com.txt" -OutFile C:\Windows\Temp\eicar.txt
