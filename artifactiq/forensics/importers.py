"""Recognize specific exported schemas. Keep originals for examiner review."""
from collections import defaultdict
from datetime import datetime, timezone, timedelta
import re


def export_time(value, *, micros=False, utc=False):
    text = str(value or "").strip()
    if micros and re.fullmatch(r"-?\d{10,18}", text):
        try:
            return (datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=int(text))).isoformat()
        except OverflowError:
            return ""
    try:
        text = re.sub(r"\s+([+-]\d{2}:?\d{2})$", r"\1", text)
        dt = datetime.fromisoformat(text.replace(" UTC", "+00:00").replace("Z", "+00:00"))
    except ValueError:
        return ""
    if dt.tzinfo is None:
        if not utc:
            return ""
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat()


def adapt(row, number):
    keys = row.keys()
    if {"RuleTitle", "Timestamp", "Computer", "EventID", "Channel"} <= keys:
        # A detection is a secondary observation. Keep its ID out of the Windows
        # event classifier and never use alert text as a new process command.
        return dict(import_tool="Hayabusa", category="Hayabusa alerts", type="Hayabusa alert",
                    timestamp=export_time(row["Timestamp"]), host=row["Computer"],
                    channel=row["Channel"], record_id=row.get("RecordID"),
                    observed_id=row["EventID"], level=row.get("Level"),
                    detail=str(row["RuleTitle"]), original=row, export_row=number)
    if {"EventId", "TimeCreated", "Computer", "Channel", "Provider"} <= keys and (
            "RecordNumber" in row or "EventRecordId" in row):
        item = dict(import_tool="EvtxECmd", category="EvtxECmd events",
                    timestamp=export_time(row["TimeCreated"], utc=True),
                    host=row["Computer"], channel=row["Channel"], provider=row["Provider"],
                    record_id=row.get("EventRecordId"), event_id=row["EventId"],
                    detail=row.get("MapDescription") or row.get("PayloadData1") or row.get("Description"),
                    original=row, export_row=number)
        if not item["event_id"]:
            item["type"] = "EvtxECmd record"
        if "sysmon" in str(item["provider"]).lower():
            item["type"] = "Sysmon event " + str(item["event_id"])
        return item
    if ({"datetime", "timestamp_desc", "parser", "message"} <= keys or
            {"timestamp", "timestamp_desc", "data_type"} <= keys):
        return dict(import_tool="Plaso", category="Plaso timeline",
                    type=str(row.get("data_type") or row.get("timestamp_desc") or "Plaso event"),
                    timestamp=export_time(row.get("datetime")) or export_time(row.get("timestamp"), micros=True),
                    host=row.get("hostname") or row.get("computer_name"),
                    user=row.get("username"), path=row.get("display_name") or row.get("filename"),
                    detail=row.get("message") or row.get("timestamp_desc"),
                    event_id=row.get("event_identifier") if str(row.get("data_type")).startswith("windows:evtx:") else None,
                    record_id=row.get("record_number"), channel=row.get("channel"),
                    original=row, export_row=number)
    return row


def correlations(events):
    """Require a unique record with matching host, channel, IDs and time."""
    def key(e):
        values = [str(x or "").strip().lower() for x in
                  (e.get("host"), e.get("channel"), e.get("record_id"),
                   e.get("observed_id") if e.get("import_tool") == "Hayabusa" else e.get("event_id"))]
        if (e.get("timestamp_epoch") is None or any(v in ("", "-", "unknown", "n/a") for v in values)
                or not all(re.fullmatch(r"[0-9]{1,20}", v) and int(v) > 0 for v in values[2:])):
            return None
        values[1] = {"sec": "security", "sys": "system", "sysmon": "microsoft-windows-sysmon/operational"}.get(values[1], values[1])
        return tuple(values)

    alerts = [e for e in events if e.get("import_tool") == "Hayabusa"]
    if not alerts:
        return []
    index = defaultdict(list)
    for e in events:
        if e.get("import_tool") != "Hayabusa" and (k := key(e)):
            index[k].append(e)
    output = []
    for alert in alerts:
        matches = [e["phase4_id"] for e in index.get(key(alert), ())
                   if abs(alert["timestamp_epoch"] - e["timestamp_epoch"]) < 1]
        output.append(dict(alert=alert["phase4_id"], title=alert["detail"],
                           status="Matched" if len(matches) == 1 else "Ambiguous" if matches else "Unverified",
                           candidates=matches))
    return output

