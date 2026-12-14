"""ArtifactIQ Phase 4: deterministic timeline, ATT&CK tagging, graph and triage branches.

This module analyzes only the normalized event snapshot in a case directory. It does
not acquire evidence or query the host OS. Scores are transparent triage heuristics,
not probabilities or claims of compromise.
"""
from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any
from .prediction import predict

PHASE4_VERSION = "4.0.0"

# Event IDs are contextual indicators, not proof by themselves.
ATTACK_RULES = {
    1102: ("Defense Evasion", "T1070.001", "Clear Windows Event Logs", "high"),
    4625: ("Credential Access", "T1110", "Brute Force (failed logon indicator)", "medium"),
    4624: ("Initial Access", "T1078", "Valid Accounts candidate (successful logon; context required)", "info"),
    4672: ("Privilege Escalation", "T1068", "Privileged logon context (review account and adjacent events)", "medium"),
    4688: ("Execution", "T1059", "Command and Scripting Interpreter (process creation; inspect command line)", "medium"),
    4697: ("Persistence", "T1543.003", "Windows Service", "high"),
    7045: ("Persistence", "T1543.003", "Windows Service", "high"),
    4104: ("Execution", "T1059.001", "PowerShell", "medium"),
    5140: ("Lateral Movement", "T1021", "Remote Services (network share access indicator)", "medium"),
    5156: ("Command and Control", "T1095", "Non-Application Layer Protocol (permitted connection; context required)", "low"),
    4663: ("Collection", "T1005", "Data from Local System (object access; inspect object and access mask)", "low"),
}

SEVERITY_POINTS = {"critical": 25, "high": 15, "medium": 8, "low": 3, "info": 0}


def _first(event: dict[str, Any], names: tuple[str, ...], default: Any = None) -> Any:
    for name in names:
        value = event.get(name)
        if value not in (None, "", [], {}):
            return value
    return default


def _parse_time(value: Any) -> tuple[str | None, float | None]:
    if value is None:
        return None, None
    raw = str(value).strip()
    match = re.fullmatch(r"/Date\((-?\d+)(?:[+-]\d+)?\)/", raw)
    if match:
        try:
            dt = datetime.fromtimestamp(int(match.group(1)) / 1000, tz=timezone.utc)
            return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z"), dt.timestamp()
        except (OverflowError, OSError, ValueError):
            return None, None
    try:
        normalized = raw.replace("Z", "+00:00") if raw.endswith("Z") else raw
        dt = datetime.fromisoformat(normalized)
        if dt.tzinfo is None:
            return None, None
        dt = dt.astimezone(timezone.utc)
        return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z"), dt.timestamp()
    except (ValueError, OverflowError, OSError):
        return None, None


def _event_id(event: dict[str, Any]) -> int | None:
    value = _first(event, ("event_id", "EventID", "eventId"))
    if isinstance(value, int):
        return value
    match = re.search(r"\b(?:event\s*id\s*[:=]?\s*)?(\d{1,6})\b", str(value or ""), re.I)
    if match:
        try:
            return int(match.group(1))
        except ValueError:
            pass
    detail = str(_first(event, ("detail", "message", "description", "raw_message"), ""))
    match = re.search(r"Event\s*ID\s*[:=]?\s*(\d{1,6})", detail, re.I)
    return int(match.group(1)) if match else None


def _classify(event: dict[str, Any]) -> list[dict[str, str]]:
    eid = _event_id(event)
    findings: list[dict[str, str]] = []
    if eid in ATTACK_RULES:
        tactic, technique, name, severity = ATTACK_RULES[eid]
        findings.append({"tactic": tactic, "technique_id": technique, "technique": name,
                         "severity": severity, "basis": f"Windows event ID {eid}; validate with surrounding evidence."})
    haystack = " ".join(str(event.get(k, "")) for k in ("type", "event_type", "detail", "message", "description", "process", "command_line")).lower()
    text_rules = [
        (("powershell", "encodedcommand", "-enc "), "Execution", "T1059.001", "PowerShell", "medium"),
        (("mimikatz", "sekurlsa", "lsass dump", "comsvcs.dll"), "Credential Access", "T1003", "OS Credential Dumping indicator", "high"),
        (("rundll32", "regsvr32", "mshta.exe"), "Execution", "T1218", "System Binary Proxy Execution indicator", "medium"),
        (("scheduled task", "schtasks.exe", "task scheduler"), "Persistence", "T1053.005", "Scheduled Task/Job", "medium"),
    ]
    for terms, tactic, tid, name, severity in text_rules:
        if any(term in haystack for term in terms):
            findings.append({"tactic": tactic, "technique_id": tid, "technique": name,
                             "severity": severity, "basis": "Matched event text; validate source and context."})
    # Deduplicate rule overlaps without suppressing distinct techniques.
    desktop = event.get("desktop_finding")
    if desktop and not any(f["technique_id"] == desktop["technique_id"] for f in findings):
        findings.append(desktop)
    unique = {f["technique_id"]: f for f in findings}
    return list(unique.values())


def _normalize_event(event: dict[str, Any], index: int) -> dict[str, Any]:
    original_time = _first(event, ("timestamp", "time", "event_time", "created_at", "datetime", "TimeCreated", "date"))
    iso, epoch = _parse_time(original_time)
    source = str(_first(event, ("source", "provider", "log_name", "channel", "artifact", "category"), "unknown"))
    event_type = str(_first(event, ("type", "event_type", "event_name", "name"), "event"))
    detail = str(_first(event, ("detail", "message", "description", "raw_message", "command_line", "path"), ""))
    eid = _event_id(event)
    source_record_id = _first(event, ("record_id", "recordId", "event_record_id", "id"))
    out = dict(event)
    out.update({
        "phase4_id": f"artifact-{event['artifact_id']}" if "artifact_id" in event else f"evt-{index + 1}",
        "source_record_id": source_record_id,
        "timestamp_utc": iso,
        "timestamp_epoch": epoch,
        "time_quality": "source_timestamp" if iso else "missing_or_unparseable",
        "source": source,
        "type": event_type,
        "detail": detail,
        "event_id": eid,
        "attack_findings": _classify(event),
    })
    return out


def _entities(event: dict[str, Any]) -> list[tuple[str, str]]:
    candidates = [
        ("user", _first(event, ("user", "username", "account", "subject_user", "target_user"))),
        ("process", _first(event, ("process", "process_name", "image", "executable"))),
        ("host", _first(event, ("host", "hostname", "computer", "computer_name"))),
        ("ip", _first(event, ("ip", "ip_address", "source_ip", "destination_ip", "client_address"))),
        ("path", _first(event, ("path", "file_path", "object_name", "target_path"))),
        ("url", _first(event, ("url", "from_page", "referrer"))),
        ("device", _first(event, ("serial", "device_id", "device_class"))),
        ("source", event.get("source")),
    ]
    result = []
    for kind, value in candidates:
        if value is None:
            continue
        text = str(value).strip()
        if text and text.lower() not in {"unknown", "none", "n/a", "-"}:
            result.append((kind, text[:240]))
    # Extract common IPs from detail text when structured fields are absent.
    detail = str(event.get("detail", ""))
    if not any(kind == "ip" for kind, _ in result):
        for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", detail)[:3]:
            octets = [int(part) for part in ip.split(".")]
            if all(0 <= part <= 255 for part in octets):
                result.append(("ip", ip))
    return result


def _make_graph(events: list[dict[str, Any]]) -> dict[str, Any]:
    nodes: dict[str, dict[str, Any]] = {}
    edges: dict[tuple[str, str, str], dict[str, Any]] = {}
    last_entity_event: dict[str, tuple[str, float | None]] = {}
    for event in events:
        event_node = f"event:{event['phase4_id']}"
        nodes[event_node] = {"id": event_node, "label": (event.get("type") or "event")[:70],
                             "kind": "event", "timestamp": event.get("timestamp_utc"),
                             "source": event.get("source"), "event_id": event.get("event_id")}
        for kind, value in _entities(event):
            entity_node = f"{kind}:{value.lower()}"
            if kind in ("source", "path") and "source_id" in event:
                entity_node = f"{kind}:{event['source_id']}:{value.lower()}"
            nodes.setdefault(entity_node, {"id": entity_node, "label": value[:70], "kind": kind})
            key = (entity_node, event_node, "observed_in")
            edges[key] = {"source": entity_node, "target": event_node, "relation": "observed_in"}
            prev = last_entity_event.get(entity_node)
            if prev:
                prev_event, prev_epoch = prev
                cur_epoch = event.get("timestamp_epoch")
                if prev_event != event_node and prev_epoch is not None and cur_epoch is not None and cur_epoch > prev_epoch:
                    edge_key = (prev_event, event_node, "same_entity_temporal_sequence")
                    edges.setdefault(edge_key, {"source": prev_event, "target": event_node,
                                                "relation": "same_entity_temporal_sequence"})
            last_entity_event[entity_node] = (event_node, event.get("timestamp_epoch"))
    return {"nodes": list(nodes.values()), "edges": list(edges.values()),
            "node_count": len(nodes), "edge_count": len(edges),
            "note": "Relationships are heuristic links based on shared parsed entities and temporal order; they are not proof of causation."}


def _branches(events: list[dict[str, Any]], findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    counts = Counter(f["technique_id"] for f in findings)
    branches = []
    branch_rules = [
        ("T1110", "Review authentication context", "Compare failed logons with successful logons, account names, source addresses and logon types.", (4625, 4624)),
        ("T1059", "Inspect process execution context", "Review process creation details, parent process, command line and adjacent PowerShell events.", (4688, 4104)),
        ("T1543.003", "Validate service persistence", "Correlate service installation with service configuration, executable path, signer and first-seen time.", (7045, 4697)),
        ("T1070.001", "Investigate possible log clearing", "Check surrounding event continuity, backup logs and other telemetry for evidence of log clearing.", (1102,)),
        ("T1003", "Check credential-access indicators", "Correlate process, endpoint protection and authentication artifacts before concluding credential access.", ()),
        ("T1021", "Review remote access evidence", "Correlate share access with logon sessions, host identity and network records.", (5140,)),
        ("T1052.001", "Trace removable-device activity", "Compare the device identifier and connection window with file activity. Establish whether any file transfer can be corroborated.", ()),
        ("T1105", "Trace a downloaded file", "Compare the saved path and download time with file hashes and later execution records.", ()),
        ("T1547.001", "Review the autorun entry", "Locate the referenced binary and verify its signer, owner and installation history.", ()),
        ("T1053.005", "Review scheduled tasks", "Check the task creator, action, executable and registration time against authorized changes.", ()),
        ("T1059.001", "Review PowerShell activity", "Inspect the recorded script and match its time and user to a process creation record.", ()),
    ]
    observed_ids = {e.get("event_id") for e in events}
    for tid, title, next_step, ids in branch_rules:
        hits = counts.get(tid, 0)
        if hits or (ids and ids[0] in observed_ids):
            # This is a deterministic triage priority, not a probability of future attacker behavior.
            score = min(95, 30 + 15 * hits + (10 if ids and observed_ids.intersection(ids) else 0))
            refs = [e["phase4_id"] for e in events if e.get("event_id") in ids or any(
                f["technique_id"] == tid for f in e["attack_findings"])]
            branches.append({"technique_id": tid, "title": title, "next_step": next_step, "event_refs": refs,
                             "priority_score": score, "confidence_label": "rule-supported lead",
                             "evidence_count": hits})
    branches.sort(key=lambda item: item["priority_score"], reverse=True)
    return branches


def analyze_events(raw_events: list[dict[str, Any]]) -> dict[str, Any]:
    events = [_normalize_event(e, i) for i, e in enumerate(raw_events) if isinstance(e, dict)]
    events.sort(key=lambda e: (e["timestamp_epoch"] is None,
                               e["timestamp_epoch"] if e["timestamp_epoch"] is not None else float("inf"),
                               e["phase4_id"]))
    findings = []
    for event in events:
        for finding in event["attack_findings"]:
            findings.append({**finding, "event_ref": event["phase4_id"],
                             "timestamp_utc": event["timestamp_utc"], "source": event["source"],
                             "event_type": event["type"]})
    # Aggregate by technique, not raw event count, so repetitive routine events do not
    # dominate the score. Recurrence adds only a small capped triage weight.
    technique_weights: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for finding in findings:
        technique_weights[finding["technique_id"]].append(finding)
    severity_points = 0
    for technique_findings in technique_weights.values():
        base = max(SEVERITY_POINTS.get(f["severity"], 0) for f in technique_findings)
        recurrence_bonus = min(6, max(0, len(technique_findings) - 1) * 2) if base else 0
        severity_points += base + recurrence_bonus
    # Saturating score avoids unbounded scores; explicitly not a probability.
    risk_score = min(100, int(round(100 * (1 - (0.985 ** severity_points))))) if severity_points else 0
    dated = [e for e in events if e["timestamp_utc"]]
    source_counts = Counter(e["source"] for e in events)
    return {
        "phase4_version": PHASE4_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
        "event_count": len(events),
        "dated_event_count": len(dated),
        "undated_event_count": len(events) - len(dated),
        "time_range": {"start": dated[0]["timestamp_utc"] if dated else None,
                       "end": dated[-1]["timestamp_utc"] if dated else None},
        "source_counts": dict(source_counts),
        "risk": {"score": risk_score, "label": "Critical" if risk_score >= 80 else "High" if risk_score >= 60 else "Elevated" if risk_score >= 35 else "Guarded" if risk_score >= 15 else "Low",
                 "method": "Transparent rule-weighted triage score; not a probability of compromise."},
        "timeline": events,
        "findings": findings,
        "attack_techniques": sorted({(f["technique_id"], f["technique"], f["tactic"]) for f in findings}),
        "graph": _make_graph(events),
        "next_steps": _branches(events, findings),
        "limitations": [
            "ATT&CK mappings are rule-based indicators and require investigator validation.",
            "The risk score is a triage heuristic, not a statistical probability or verdict.",
            "Temporal or shared-entity graph edges do not establish causation.",
            "Events without parseable source timestamps are retained and placed after dated events; no timestamps are fabricated.",
        ],
    }


def analyze_case(case):
    """Translate parsed desktop artifacts into the web engine's normalized event format."""
    events = []
    for row in case.rows("SELECT a.*, f.path file_path, s.name source_name FROM artifacts a "
                         "JOIN sources s ON s.id=a.source_id LEFT JOIN files f ON f.id=a.file_id ORDER BY a.id"):
        details = json.loads(row["details"] or "{}")
        timestamp = None
        if row["ts"]:
            try:
                timestamp = datetime.fromtimestamp(row["ts"], timezone.utc).isoformat()
            except (ValueError, OSError, OverflowError):
                pass
        event = dict(details, artifact_id=row["id"], file_id=row["file_id"], source_id=row["source_id"],
                     source=row["source_name"], evidence_path=row["file_path"], timestamp=timestamp,
                     type=row["type"], detail=row["title"], category=row["category"],
                     host=_first(details, ("computer", "Computer", "hostname", "host")),
                     user=_first(details, ("TargetUserName", "TargetUser", "SubjectUserName", "SubjectUser", "User", "user", "username")),
                     ip=_first(details, ("IpAddress", "source_ip", "ip")),
                     process=_first(details, ("NewProcessName", "ProcessName", "Image", "process_name", "process")),
                     command_line=_first(details, ("CommandLine", "command_line", "command", "ScriptBlockText")),
                     path=_first(details, ("saved_to", "ObjectName", "ImagePath", "path"), row["file_path"]))
        # Only trust technique mappings produced by desktop parsers.
        event.pop("desktop_finding", None)
        if row["mitre_id"]:
            event["desktop_finding"] = dict(technique_id=row["mitre_id"], technique=row["mitre_name"],
                                            tactic=row["tactic"], severity=row["confidence"],
                                            basis=row["type"] + " matched the desktop parser rule.")
        events.append(event)
    result = analyze_events(events)
    result["predictions"] = predict(result["timeline"])
    return result
