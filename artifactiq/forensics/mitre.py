"""Small, explicit rule table mapping artifacts to MITRE ATT&CK techniques.

Each tag carries a confidence. An artifact alone rarely proves a technique, so
most tags are 'low' or 'medium' and the UI labels them as indicators.
"""
from __future__ import annotations

TECHNIQUES = {  # id -> (name, tactic)
    "T1070.001": ("Indicator Removal: Clear Windows Event Logs", "Defense Evasion"),
    "T1021.001": ("Remote Services: Remote Desktop Protocol", "Lateral Movement"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1078": ("Valid Accounts", "Defense Evasion"),
    "T1136.001": ("Create Account: Local Account", "Persistence"),
    "T1543.003": ("Create or Modify System Process: Windows Service", "Persistence"),
    "T1053.005": ("Scheduled Task/Job: Scheduled Task", "Execution"),
    "T1052.001": ("Exfiltration Over Physical Medium: Exfiltration over USB", "Exfiltration"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1547.001": ("Boot or Logon Autostart Execution: Registry Run Keys", "Persistence"),
}
EXEC_EXT = {"exe", "dll", "ps1", "bat", "cmd", "vbs", "js", "scr", "msi", "hta"}
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "iso"}


def tag(slug: str, details: dict):
    """Returns (technique_id, confidence) or None."""
    if slug == "log_cleared":
        return "T1070.001", "high"
    if slug == "logon" and str(details.get("LogonType")) == "10":
        return "T1021.001", "medium"
    if slug == "failed_logon":
        return "T1110", "low"
    if slug == "explicit_logon":
        return "T1078", "low"
    if slug == "account_created":
        return "T1136.001", "medium"
    if slug == "service_installed":
        return "T1543.003", "medium"
    if slug == "task_created":
        return "T1053.005", "medium"
    if slug == "usb_connected":
        return "T1052.001", "low"
    if slug == "run_key":
        return "T1547.001", "medium"
    if slug == "download":
        ext = str(details.get("file", "")).rsplit(".", 1)[-1].lower()
        if ext in EXEC_EXT:
            return "T1105", "medium"
        if ext in ARCHIVE_EXT:
            return "T1105", "low"
    return None
