"""Group branch evidence for browsing without changing case records or review keys."""
from collections import defaultdict
import json

from .activity import POINTS

FIELDS = {
    "T1543.003": (("Service", "ServiceName"), ("Binary", "ImagePath", "ServiceFileName"),
                  ("Startup", "StartType", "ServiceStartType"), ("Type", "ServiceType"),
                  ("Service account", "AccountName", "ServiceAccount")),
    "T1110": (("Account", "TargetUserName", "user"), ("Domain", "TargetDomainName"),
              ("Source address", "IpAddress", "ip"), ("Logon type", "LogonType"),
              ("Result", "type"), ("Status", "Status"), ("Substatus", "SubStatus")),
    "T1059": (("Image", "NewProcessName", "Image", "process", "Path"),
              ("Parent", "ParentProcessName", "ParentImage"), ("PID", "NewProcessId", "ProcessId"),
              ("User", "user"), ("Command", "CommandLine", "command_line")),
    "T1059.001": (("Script or host", "Path", "Image", "process"), ("Block ID", "ScriptBlockId"),
                  ("User", "user"), ("Content", "ScriptBlockText", "command_line")),
    "T1105": (("Destination", "saved_to", "destination_path", "file"), ("From", "url", "from_page"),
              ("Bytes", "bytes"), ("SHA-256", "sha256", "SHA256")),
    "T1547.001": (("Entry", "name", "value_name"), ("Registry key", "key"), ("Command", "command", "value")),
    "T1053.005": (("Task", "TaskName", "name"), ("Creator", "SubjectUserName", "user"),
                  ("Definition", "TaskContent", "command")),
    "T1052.001": (("Device", "device_id", "serial"), ("Volume", "volume_id", "VolumeGuid"),
                  ("Local timestamp", "local_time")),
    "T1021": (("Share", "ShareName"), ("Account", "SubjectUserName", "user"),
              ("Address", "IpAddress", "ip"), ("Local path", "ShareLocalPath")),
    "T1070.001": (("Account", "SubjectUserName", "user"), ("Log", "channel", "log"), ("Logon ID", "SubjectLogonId")),
    "T1003": (("Process", "Image", "process"), ("Account", "user"), ("Command", "command_line")),
}


def first(event, *keys):
    for k in keys:
        v = event.get(k)
        if v is not None and str(v).strip() not in ("", "-"):
            return str(v).strip()
    return ""


def facts(tid, event):
    return {label: first(event, *keys) for label, *keys in FIELDS.get(tid, ())}


def copy_key(e):
    # Only collapse identifiable log records with identical source payloads.
    if not all(e.get(k) for k in ("host", "channel", "provider", "source_record_id", "timestamp_utc")):
        return e["phase4_id"]
    skip = {"phase4_id", "artifact_id", "source_id", "source", "file_id", "evidence_path",
            "activity_level", "activity", "activity_rule", "activity_reason", "supporting_refs", "attack_findings"}
    return json.dumps({k: v for k, v in e.items() if k not in skip}, sort_keys=True, ensure_ascii=False)


def group_records(branch, events):
    groups = defaultdict(dict)
    tid = branch["technique_id"]
    for ref in branch["event_refs"]:
        e = events[ref]
        host = first(e, "host") or f"Source #{e.get('source_id', '?')}"
        fields = facts(tid, e)
        subject = next(iter(fields.values()), "") or first(e, "detail", "type") or ref
        if tid == "T1110":
            subject = " · ".join(filter(None, (fields["Domain"], subject, fields["Source address"], fields["Logon type"])))
        elif tid == "T1547.001":
            subject = " · ".join(filter(None, (subject, fields["Registry key"])))
        groups[host, subject].setdefault(copy_key(e), []).append(e)
    result = []
    for (host, subject), records in groups.items():
        rows = sorted(records.values(), key=lambda r: r[0].get("timestamp_epoch") if
                      r[0].get("timestamp_epoch") is not None else float("-inf"), reverse=True)
        strongest = max((row[0] for row in rows), key=lambda e: e["activity_level"])
        result.append(dict(host=host, subject=subject, rows=rows, score=POINTS[strongest["activity_level"]]))
    return sorted(result, key=lambda g: (-g["score"], g["subject"].casefold(), g["host"]))


def guidance(branch, event, fields, changes):
    tid = branch["technique_id"]
    if changes:
        return "Verify the changed " + ", ".join(changes) + " against approved changes and the earlier record."
    if tid == "T1543.003":
        binary = fields["Binary"]
        if not binary:
            return "No service binary was recorded. Obtain the service configuration before assessing persistence."
        if binary.lower().endswith(".sys"):
            return f"Compare {binary} with driver installation records and verify the indexed driver signature."
        return f"Check the signer and installation history of {binary}. An installation event alone cannot establish a service start."
    if tid == "T1110":
        if event.get("event_id") == 4624:
            return "Verify whether the account owner recognizes this login. Compare the source address and logon type."
        return "Check for a later success with the same account and source address. A failed login alone cannot establish access."
    if tid == "T1059.001" and fields["Script or host"].lower().endswith(".psd1"):
        return "This record references a module manifest. Separate exported command names from invoked expressions."
    if tid == "T1105" and not fields["SHA-256"]:
        return "The download lacks a recorded SHA-256. Verify the saved file before attributing later execution."
    if tid == "T1059" and not fields["Command"]:
        return "Command line unavailable. Check process creation logs or a matching memory capture for arguments."
    return branch["next_step"]
