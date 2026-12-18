"""Context rules for normalized artifacts in chronological order."""
from collections import Counter, defaultdict, deque
import re

LEVELS = ("Normal activity", "Unusual activity", "Suspicious activity", "Corroborated malicious activity")
POINTS = (0, 20, 60, 90)


def _value(event, *keys):
    for key in keys:
        value = event.get(key)
        if isinstance(value, str) and value.strip().lower() not in ("", "-", "unknown", "n/a"):
            return value.strip().casefold()
    return ""


def _mark(event, tier, rule, reason, refs=()):
    if event["activity_level"] >= tier:
        return
    event.update(activity_level=tier, activity=LEVELS[tier], activity_rule=rule,
                 activity_reason=reason, supporting_refs=tuple(refs))


def _hash(event):
    value = _value(event, "sha256", "SHA256")
    if not value:
        match = re.search(r"(?:^|,)\s*sha256=([a-f0-9]{64})(?:,|$)", _value(event, "Hashes", "hashes"))
        value = match[1] if match else ""
    return value if re.fullmatch("[a-f0-9]{64}", value) and len(set(value)) > 1 else ""


def assess(events):
    failures = defaultdict(lambda: deque(maxlen=5))
    alerts, executions = [], defaultdict(list)
    for e in events:
        e.update(activity_level=0, activity=LEVELS[0], activity_rule="Routine or unflagged",
                 activity_reason="No elevated context rule matched. Safety has not been verified.",
                 supporting_refs=())
        eid, ts = e["event_id"], e["timestamp_epoch"]
        host = _value(e, "host", "Computer", "computer", "hostname")
        provider = _value(e, "provider", "Provider")
        kind = _value(e, "type")
        techniques = {f["technique_id"] for f in e["attack_findings"]}
        if eid == 1102 or "T1070.001" in techniques:
            _mark(e, 2, "Log clearing", "A log was cleared. Check the administrator and maintenance window.")
        elif "T1003" in techniques:
            _mark(e, 1, "Sensitive tool reference", "Text mentions a credential-access indicator. Verify execution.")
        elif techniques.intersection({"T1543.003", "T1136.001", "T1547.001"}):
            _mark(e, 1, "Configuration change", "Check this service, account or autorun entry against approved changes.")
        cmd = _value(e, "command_line", "CommandLine", "ScriptBlockText")
        if cmd and re.search(r"(?:^|\s)-(?:enc|encodedcommand)\s", cmd) and (
                eid == 4104 or "powershell" in cmd or "powershell" in _value(e, "process", "Image")):
            _mark(e, 2, "Encoded PowerShell", "Encoded arguments in recorded PowerShell activity need review.")
        if eid in (4624, 4625) and ts is not None:
            user = _value(e, "TargetUserName", "user", "username")
            ip = _value(e, "IpAddress", "ip", "source_ip")
            if host and user and ip:
                key = (host, _value(e, "TargetDomainName", "domain"), user, ip)
                window = failures[key]
                while window and ts - window[0][0] > 300:
                    window.popleft()
                if eid == 4625:
                    # Count distinct times conservatively when logs overlap.
                    if not window or window[-1][0] != ts:
                        window.append((ts, e["phase4_id"]))
                    if len(window) >= 5:
                        _mark(e, 1, "Repeated failed logons",
                              "Five distinct failed logon times within five minutes for this host, user and IP.",
                              [ref for _, ref in window if ref != e["phase4_id"]])
                else:
                    if len(window) >= 5 and ts > window[-1][0]:
                        _mark(e, 2, "Success after failed logons",
                              "A successful logon followed five failures within five minutes on the same host, user and IP.",
                              [ref for _, ref in window])
                    window.clear()
        if kind == "malware_alert" and _value(e, "verdict") == "malicious":
            _mark(e, 2, "Malware alert", "A malicious verdict was recorded. Matching execution evidence is required.")
            if provider and "sysmon" not in provider and host and ts is not None and _hash(e):
                alerts.append((e, (host, _hash(e))))
        elif eid == 1 and provider in ("microsoft-windows-sysmon", "sysmon") and host and ts is not None:
            digest = _hash(e)
            if digest and _value(e, "Image", "process", "image"):
                executions[host, digest].append(e)

    for alert, key in alerts:
        for process in executions[key]:
            if abs(process["timestamp_epoch"] - alert["timestamp_epoch"]) > 300:
                continue
            if alert.get("file_id") is not None and alert["file_id"] == process.get("file_id"):
                continue
            for event, other in ((alert, process), (process, alert)):
                _mark(event, 3, "Malicious verdict and execution",
                      "A security alert and Sysmon process creation match on host and SHA-256 within five minutes. "
                      "Verify the alert provider and source integrity.", [other["phase4_id"]])
            break

    counts = Counter(e["activity"] for e in events)
    strongest = max((e["activity_level"] for e in events), default=0)
    rules = Counter(e["activity_rule"] for e in events if e["activity_level"] == strongest)
    contributions = []
    for i, (rule, hits) in enumerate(rules.most_common()):
        points = POINTS[strongest] if i == 0 else 5 if strongest and i <= 2 else 0
        contributions.append(dict(rule=rule, matches=hits, points=points))
    score = sum(r["points"] for r in contributions)
    return dict(score=score, points=score, label=LEVELS[strongest] if events else "No events",
                counts={level: counts[level] for level in LEVELS}, contributions=contributions,
                method="Highest context tier plus five points for up to two additional distinct rules at that tier.")


def priority_label(result):
    """Keep the per-event classification separate from the case assessment."""
    risk = result["risk"]
    if risk["score"] or not result["event_count"]:
        return risk["label"]
    parts = ["No elevated rules matched."]
    findings = len(result["findings"])
    if findings:
        noun = "finding" if findings == 1 else "findings"
        parts.append(f"Review {findings:,} ATT&CK {noun}.")
    if result.get("predictions"):
        parts.append("Check Activity predictions for possible follow-up activity.")
    return " ".join(parts)
