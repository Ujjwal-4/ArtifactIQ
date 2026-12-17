"""Process identity fields for Windows Security, Sysmon and structured imports."""
from datetime import datetime
from pathlib import PureWindowsPath
import re


def pid(raw):
    text = str(raw or "").strip().lower()
    if re.fullmatch(r"(?:0x[0-9a-f]{1,8}|[0-9]{1,10})", text):
        n = int(text, 16 if text.startswith("0x") else 10)
        if 0 < n < 2**32:
            return n


def absolute(raw):
    path = PureWindowsPath(raw)
    return str(path).casefold() if path.is_absolute() and ".." not in path.parts else ""


def start_time(raw):
    try:
        dt = datetime.fromisoformat(str(raw).upper().replace("Z", "+00:00"))
        return dt.timestamp() if dt.tzinfo else None
    except (ValueError, OverflowError, OSError):
        return None


def actor_fields(e, action, value, guid):
    if action == "child":
        parent = value(e, "ParentProcessId", "ParentPID", "parent_pid")
        if e.get("event_id") == 4688:
            parent = parent or value(e, "ProcessId")
        return (guid(e, "ParentProcessGuid", "parent_process_guid"), pid(parent),
                absolute(value(e, "ParentImage", "ParentProcessName", "parent_image")),
                value(e, "ParentStartTimeUtc"))
    if action == "change" and e.get("event_id") != 13:
        return (guid(e, "InitiatingProcessGuid", "initiating_process_guid"),
                pid(value(e, "InitiatingProcessId", "initiating_process_id")),
                absolute(value(e, "InitiatingProcessImage", "initiating_process_image")),
                value(e, "InitiatingStartTimeUtc"))
    return (guid(e, "ProcessGuid", "ProcessGUID", "process_guid"),
            pid(value(e, "ProcessId", "ProcessID", "PID", "pid", "process_id")),
            absolute(value(e, "Image", "image", "ProcessName", "Application", "process", "Path")),
            value(e, "ProcessStartTimeUtc", "StartTimeUtc", "process_start_time"))


def action_kind(e, family, kind, code, value):
    if family == "process":
        return "child"
    if code == 5 or e.get("event_id") == 4689 or kind == "process terminated":
        return "end"
    if code == 22 or kind == "dns query":
        return "dns"
    if family == "network":
        return "network"
    if code == 11 or kind == "file created":
        return "file"
    if code == 13 and re.search(r"\\currentversion\\run(?:once)?\\", value(e, "TargetObject")):
        return "change"
    if family == "persistence":
        return "change"
