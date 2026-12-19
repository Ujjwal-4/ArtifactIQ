"""Read local channels incrementally. A poll never acquires physical memory."""
from hashlib import sha256
import json
import ntpath
import os
import re

from .event_reader import native_events
from .modules import _evtx_record
from .prediction import execution_signal

SYSMON = "Microsoft-Windows-Sysmon/Operational"
PS = "Microsoft-Windows-PowerShell/Operational"
DEFENDER = "Microsoft-Windows-Windows Defender/Operational"
CHANNELS = {
    "Security": (4688, 1102),
    "System": (7045,),
    PS: (4104,),
    SYSMON: (1, 8, 25),
    DEFENDER: (1116,),
}
LIMIT = 2000
ACTION = "RAM capture recommended"


def reason(event):
    eid = int(event["eid"])
    channel = event["channel"]
    provider = (event["provider"] or "").casefold()
    fields = event["data"]
    if eid not in CHANNELS.get(channel, ()):
        return ""
    if channel == SYSMON and provider != "microsoft-windows-sysmon":
        return ""
    if eid in (4688, 1, 4104):
        if eid == 4688 and provider != "microsoft-windows-security-auditing":
            return ""
        if eid == 4104 and provider != "microsoft-windows-powershell":
            return ""
        if eid == 4104 and str(fields.get("Path", "")).lower().endswith(".psd1"):
            # A list of exported cmdlets is not an invocation.
            text = fields.get("ScriptBlockText", "")
            if re.search(r"(?im)^\s*(?:Cmdlets|Functions)ToExport\s*=", text) and not re.search(
                    r"(?im)(?:^|[;|({])\s*(?:iex|invoke-expression|invoke-webrequest|iwr|irm)\s+[^,]", text):
                return ""
        signal = execution_signal(dict(fields, event_id=eid, provider=provider))
        return signal[1] if signal else ""
    if eid == 1102 and provider == "microsoft-windows-eventlog":
        return "Security audit log cleared. Verify maintenance and preserve volatile context."
    if eid == 7045 and provider == "service control manager":
        path = fields.get("ImagePath", "").replace("/", "\\").lower()
        if re.search(r"\\(?:temp|downloads|users\\public|appdata\\local\\temp)\\|%temp%\\", path):
            return "New service references a writable staging directory. Verify the installer and service process."
    if eid == 25:
        return "Sysmon reported process tampering. Check the image and in-memory process state."
    if eid == 8 and ntpath.basename(fields.get("TargetImage", "")).lower() in (
            "lsass.exe", "winlogon.exe", "services.exe"):
        return "A remote thread targeted a sensitive process. Check for approved security software."
    if eid == 1116 and provider == "microsoft-windows-windows defender":
        return "Defender reported a detection. Check protection history for remediation and running processes."
    return ""


def edge(channel, reverse, cancel):
    with native_events(channel, cancel, live=True, reverse=reverse) as (_, stream):
        xml = next(stream, None)
    if xml is None:
        return 0
    event = _evtx_record(xml)
    if not event:
        raise ValueError("Cannot read the channel boundary")
    return int(event["record_id"])


def read_channel(channel, cursor, since, cancel, *, matcher=None):
    high = edge(channel, True, cancel)
    warning = ""
    if cursor and high < cursor:
        warning = "Record IDs reset. Earlier events may be missing."
        cursor = 0
    if high == cursor or high == 0:
        return high, [], 0, warning, False
    if cursor:
        low = edge(channel, False, cancel)
        if low > cursor + 1:
            warning = "Log rolled over. Earlier records may be missing."
    start = (f"EventRecordID > {cursor}" if cursor is not None else
             f"TimeCreated[@SystemTime >= '{since}']")
    ids = " or ".join(f"EventID={n}" for n in CHANNELS.get(channel, ()))
    scope = "" if matcher else f"({ids}) and "
    query = f"*[System[{scope}{start} and EventRecordID <= {high}]]"
    alerts = []
    count = skipped = 0
    last = cursor or 0
    with native_events(channel, cancel, live=True, xpath=query) as (_, stream):
        for xml in stream:
            event = _evtx_record(xml)
            if not event or event["channel"] != channel or not event["record_id"].isdigit():
                skipped += 1
                continue
            number = int(event["record_id"])
            if not last < number <= high:
                continue
            count += 1
            last = number
            why = matcher(event) if matcher else reason(event)
            if why:
                data = event["data"]
                image = next((data[k] for k in ("NewProcessName", "Image", "TargetImage", "Path",
                                                "ServiceName", "Threat Name") if data.get(k)), "")
                alerts.append(dict(channel=channel, event=event["eid"], record=number,
                                   host=event["computer"], utc=event["ts"], subject=image[:512],
                                   reason=why, sha256=sha256(xml.encode("utf-8")).hexdigest()))
            if count >= LIMIT:
                break
    if skipped:
        warning += f" {skipped} unreadable events."
    more = count >= LIMIT and last < high
    return last if more else high, alerts, count, warning.strip(), more


def poll(cursors, since, cancel, *, matcher=None, channels=CHANNELS):
    next_ids = dict(cursors)
    alerts, status = [], {}
    pending = False
    for channel in channels:
        if cancel():
            break
        try:
            if os.name != "nt":
                raise OSError("Windows only")
            options = {"matcher": matcher} if matcher else {}
            pos, rows, count, warning, more = read_channel(channel, cursors.get(channel), since, cancel, **options)
            next_ids[channel] = pos
            alerts.extend(rows)
            pending |= more
            status[channel] = f"{count} checked" + (" · catching up" if more else "") + (" · " + warning if warning else "")
        except (OSError, ValueError) as exc:
            code = getattr(exc, "winerror", None)
            status[channel] = {5: "Access denied", 15007: "Channel unavailable", 2: "Channel unavailable"}.get(
                code, f"Unavailable · {exc}")
    return next_ids, alerts, status, pending


def history(case):
    result = []
    for row in case.rows("SELECT details FROM custody WHERE action=? ORDER BY id DESC LIMIT 500", (ACTION,)):
        try:
            a = json.loads(row["details"])
            if isinstance(a, dict) and all(k in a for k in ("sha256", "channel", "event", "record", "utc",
                                                            "host", "subject", "reason")):
                result.append(a)
        except (TypeError, ValueError):
            continue
    return result
