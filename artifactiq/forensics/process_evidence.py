"""Corroborate one live process observation with parsed Windows creation events."""
import json
from datetime import datetime, timezone
from pathlib import PureWindowsPath

START_TOLERANCE = 2  # seconds; accounts for differing timestamp precision


def utc(value, implied_utc=False):
    try:
        result = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if result.tzinfo is None:
            if not implied_utc:
                return None
            result = result.replace(tzinfo=timezone.utc)
        return result.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None


def pid(value):
    raw = str(value).strip().lower()
    try:
        number = int(raw, 16 if raw.startswith("0x") else 10)
        return number if number >= 0 else None
    except ValueError:
        return None


def image_name(value):
    return PureWindowsPath(str(value or "").strip('"')).name.casefold().removesuffix(".exe")


def supporting_events(case, snapshot, previous=None):
    target = json.loads(snapshot["details"])
    target_pid = pid(target.get("Id"))
    host = str(target.get("computer") or "").strip().casefold()
    start = utc(target.get("StartTimeUtc"))
    observed = utc(target.get("timestamp"))
    image = image_name(target.get("ProcessName"))
    results = []
    available = 0
    same_host = 0
    if target_pid is None:
        return "The selected snapshot has no usable PID.", results
    for art in case.conn().execute(
        "SELECT id,ts,details FROM artifacts WHERE module IN ('Event logs','Structured events') "
        "AND lower(CAST(json_extract(details,'$.event_id') AS TEXT)) IN ('4688','1') ORDER BY ts,id"
    ):
        d = {k.casefold(): v for k, v in json.loads(art["details"]).items()}
        code = str(d["event_id"])
        provider = str(d.get("provider") or "").strip().casefold()
        channel = str(d.get("channel") or d.get("log") or "").strip().casefold()
        if code == "4688" and (provider == "microsoft-windows-security-auditing" or channel in ("security","security.evtx")):
            source = "Security 4688"
            event_pid = pid(d.get("newprocessid", d.get("process_id")))
            binary = d.get("newprocessname") or d.get("process_name")
        elif code == "1" and (provider == "microsoft-windows-sysmon" or channel == "microsoft-windows-sysmon/operational"):
            source = "Sysmon 1"
            event_pid = pid(d.get("processid", d.get("process_id")))
            binary = d.get("image") or d.get("process_name")
        else:
            continue
        available += 1
        event_host = str(d.get("computer") or d.get("hostname") or d.get("host") or "").strip().casefold()
        if host and event_host and event_host != host:
            continue
        if host and event_host == host:
            same_host += 1
        if target_pid != event_pid:
            continue
        when = utc(d.get("utctime"), True) if source == "Sysmon 1" else None
        when = when or utc(d.get("original_time") or d.get("timestamp") or d.get("timecreated") or d.get("ts_utc"))
        if when is None and art["ts"]:
            when = datetime.fromtimestamp(art["ts"], timezone.utc)
        reasons = [f"PID {target_pid} matches"]
        conflicts, gaps = [], []
        if host and event_host:
            reasons.append(f"host {host} matches")
        else:
            gaps.append("host missing")
        name = image_name(binary)
        if image and name:
            if image == name:
                reasons.append(f"executable {image} matches")
            else:
                conflicts.append(f"executable {name} differs from {image}")
        else:
            gaps.append("executable name unavailable")
        if when and start:
            delta = abs((when - start).total_seconds())
            if delta <= START_TOLERANCE:
                reasons.append(f"start times differ by {delta:.3f} s")
            else:
                conflicts.append(f"start times differ by {delta:.3f} s (possible PID reuse)")
        else:
            gaps.append("snapshot start time or event time unavailable")
        if when and observed and (when-observed).total_seconds() > START_TOLERANCE:
            conflicts.append("event follows the snapshot")
        if previous and when and when < previous:
            # Snapshot boundaries mark collection start. A missing process in a
            # previous list is weaker evidence than its recorded start time.
            reasons.append("event predates the earlier capture")
        status = "Excluded" if conflicts else "Candidate" if gaps else "Corroborates"
        results.append((status, art["id"], source, when.isoformat() if when else "Unknown time",
                        "; ".join(reasons + conflicts + gaps)))
    # A rapid PID reuse can place two separate starts inside the tolerance.
    # Allow agreement between providers but flag competing starts within one.
    starts = {}
    for status, _, source, stamp, _ in results:
        if status == "Corroborates":
            starts.setdefault(source, set()).add(stamp)
    if any(len(times) > 1 for times in starts.values()):
        results = [("Candidate", ref, src, stamp, reason + "; multiple creation times fit this PID and window")
                   if status == "Corroborates" else (status, ref, src, stamp, reason)
                   for status, ref, src, stamp, reason in results]
    order = {"Corroborates": 0, "Candidate": 1, "Excluded": 2}
    results.sort(key=lambda row: order[row[0]])
    if not available:
        message = "No parsed Security 4688 or Sysmon 1 creation events in this case. Add the relevant logs and run analysis."
    elif not results:
        message = f"No matching PID in the eligible creation events. {same_host} creation records had the selected host."
    else:
        message = f"Compared host, new-process PID, executable basename and UTC start time (±{START_TOLERANCE} seconds)."
    return message, results
