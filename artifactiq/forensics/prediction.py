"""Deterministic next-activity hypotheses grounded in cited case events."""
from bisect import bisect_right
from collections import defaultdict
from pathlib import PureWindowsPath


def event_family(e):
    code = e.get("event_id")
    kind = e["type"].lower()
    if code == 4625 or kind in ("logon_failure", "failed logon"):
        return "failed login"
    if code == 4624 or kind in ("logon_success", "logon"):
        return "successful login"
    if code in (4688, 4104) or kind in ("process_created", "process created", "powershell script block"):
        return "process"
    if code in (7045, 4697, 4698) or kind in ("service_installed", "scheduled_task_created", "run key entry"):
        return "persistence"
    if kind in ("file download", "file_downloaded"):
        return "download"
    if kind in ("network_connection", "network connection permitted") or code == 5156:
        return "network"
    if kind in ("usb device first installed", "usb_device_connected"):
        return "USB"
    if kind in ("file_created", "file modified", "file_accessed", "object accessed") or code == 4663:
        return "file"
    return ""


# Rules describe an investigative hypothesis and the field needed to check it.
RULES = (
    ("failed login", "successful login", "account", "A successful login may follow failed attempts",
     "Check the account, source address and logon type against the authentication records."),
    ("download", "process", "filename", "A downloaded file may be executed",
     "Compare the executable path and hash with the original download. A shared filename is a candidate link."),
    ("process", "network", "process", "A process may make an outbound connection",
     "Check the destination, process ID and lifetime in network telemetry."),
    ("process", "persistence", "host", "A script may be followed by a persistence change",
     "Review service, task and autorun changes on the same host."),
    ("USB", "file", "host", "File activity may follow device attachment",
     "Check the volume identifier and file path to establish whether the device was involved."),
)


def identity(e, field, family):
    host = str(e.get("host") or "").strip().casefold()
    if host in ("", "-", "unknown"):
        # Scope to the indexed source when the host was not recorded.
        host = ("source", e["source_id"])
    if field == "host":
        return host, "*"
    value = e.get("user") if field == "account" else e.get("process")
    if field == "filename" and family == "download":
        value = e.get("saved_to") or e.get("destination_path") or e.get("file")
    if not value or str(value).strip() in ("", "-"):
        return None
    return host, PureWindowsPath(str(value)).name.casefold() if field != "account" else str(value).casefold()


def predict(timeline):
    families = defaultdict(list)
    for e in timeline:
        families[event_family(e)].append(e)
    scenarios = []
    for trigger, follow, field, title, advice in RULES:
        candidates = defaultdict(list)
        for e in families[follow]:
            key = identity(e, field, follow)
            if key and e["timestamp_epoch"] is not None:
                candidates[key].append((e["timestamp_epoch"], e["artifact_id"]))
        for rows in candidates.values():
            rows.sort()
        groups = {}
        for e in families[trigger]:
            if trigger == "process" and not any(s in str(e.get("process") or e.get("command_line") or "").lower()
                                                for s in ("powershell", "wscript", "cscript", "cmd.exe")):
                continue
            key = identity(e, field, trigger)
            # Each rule groups evidence while preserving an actual trigger/match pair.
            group = groups.setdefault(key, dict(title=title, advice=advice, trigger=trigger, follow=follow,
                                                trigger_id=e["artifact_id"], match_id=None, count=0,
                                                context=str(e.get("host") or e["source"]), identity=field))
            group["count"] += 1
            ts = e["timestamp_epoch"]
            if not key or ts is None or group["match_id"]:
                continue
            rows = candidates.get(key, [])
            i = bisect_right(rows, (ts, float("inf")))
            if i < len(rows) and rows[i][0] <= ts + 3600:
                group.update(trigger_id=e["artifact_id"], match_id=rows[i][1])
        scenarios.extend(groups.values())
    return scenarios
