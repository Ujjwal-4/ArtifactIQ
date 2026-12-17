"""Ordered, evidence-linked hypotheses. Group for display, match per observation."""
from bisect import bisect_right
from collections import defaultdict
from pathlib import PureWindowsPath
from uuid import UUID
import re
from .remote_predictions import parse as parse_remote, remote_groups

# Local review windows in minutes, not calibrated forecasts.
RULES = {
    "login": ("Authentication", "A successful login may follow a failure", 15,
              "Compare account, domain, source IP and logon type. A retry may be legitimate."),
    "download": ("Downloads", "A flagged download may run", 60,
                 "Compare the complete saved path with the new process image. A path can be reused."),
    "execution": ("Suspicious execution", "What could follow this program or script?", 15,
                  "Verify the trigger against approved automation and endpoint alerts. Linked actions can be legitimate."),
    "usb": ("Removable media", "File activity may follow USB attachment", 30,
            "Compare the volume identifier and file operation. Access alone cannot establish copying."),
}


def value(event, *keys):
    for key in keys:
        item = str(event.get(key) or "").strip().strip('"').casefold()
        if item not in ("", "-", "unknown", "none", "n/a", "null", "(null)"):
            return item
    return ""


def guid(event, *keys):
    try:
        parsed = UUID(value(event, *keys))
        return str(parsed) if parsed.int else ""
    except ValueError:
        return ""


def event_family(e):
    code = e.get("event_id")
    kind = value(e, "type").replace("_", " ")
    sysmon = value(e, "provider", "Provider") in ("sysmon", "microsoft-windows-sysmon")
    if code == 4625 or kind in ("logon failure", "failed logon"):
        return "failed login"
    if code == 4624 or kind in ("logon success", "logon"):
        return "successful login"
    if code == 4104:
        return ""  # a script block does not identify a newly launched image
    if code == 4688 or (sysmon and code == 1) or kind == "process created":
        return "process"
    if code in (7045, 4697, 4698) or kind in ("service installed", "scheduled task created", "run key entry"):
        return "persistence"
    if kind in ("file download", "file downloaded"):
        return "download"
    if (sysmon and code == 3) or kind in ("network connection", "network connection permitted") or code == 5156:
        return "network"
    if kind in ("usb device first installed", "usb device connected"):
        return "USB"
    if kind in ("file created", "file modified", "file accessed", "object accessed") or code == 4663:
        return "file"
    return ""


def _sha256(e):
    digest = value(e, "sha256", "SHA256")
    if re.fullmatch("[0-9a-f]{64}", digest):
        return digest
    match = re.search(r"(?:^|,)\s*sha256=([0-9a-f]{64})(?:,|$)", value(e, "Hashes", "hashes"))
    return match[1] if match else ""


def _scope(e):
    host = value(e, "host", "Computer", "computer", "hostname")
    if host:
        return ("host", host)
    if e.get("source_id") is not None:
        return ("source", e["source_id"])
    return None


def _account(e):
    return tuple(value(e, *keys) for keys in (
        ("TargetUserName", "user", "username"), ("TargetDomainName", "domain"),
        ("IpAddress", "ip", "source_ip"), ("LogonType", "logon_type")))


def _observations(e):
    """Yield rule, role, matching identity, display subject. No host-only joins."""
    family = event_family(e)
    if family in ("failed login", "successful login"):
        remote = parse_remote(e)
        if remote and remote[0] == "SSH":
            return
        account = _account(e)
        user, domain, ip, logon = account
        subject = (domain + "\\" if domain else "") + user
        yield "login", family == "failed login", account if user else None, subject
    elif family == "download":
        path = PureWindowsPath(value(e, "saved_to", "destination_path", "file"))
        if path.suffix in (".exe", ".com", ".scr") and value(e, "verdict") in ("malicious", "suspicious"):
            yield "download", True, str(path) if path.is_absolute() else None, str(path)
    elif family == "process":
        path = PureWindowsPath(value(e, "NewProcessName", "Image", "image", "process"))
        if path.is_absolute():
            yield "download", False, str(path), ""
    elif family in ("USB", "file"):
        key = value(e, "volume_id", "VolumeGuid", "volume_serial")
        yield "usb", family == "USB", key, key or value(e, "device_id", "serial")



PROCESS_CHECKS = {
    "child": ("Child process", "Compare the child image and arguments with the parent’s normal behavior."),
    "dns": ("DNS lookup", "Check the queried name. A lookup does not establish a connection."),
    "network": ("Network connection", "Verify direction and destination before inferring transfer."),
    "file": ("File creation", "Review the target path and file hash. Creation alone cannot show execution."),
    "change": ("Persistence change", "Verify the startup entry, scheduled task or service against approved changes."),
}


def execution_signal(e):
    kind = value(e, "type").replace("_", " ")
    block = e.get("event_id") == 4104 or kind == "powershell script block"
    if not block and kind != "running processes snapshot" and event_family(e) != "process":
        return None
    image = value(e, "NewProcessName", "Image", "image", "process", "process_name", "ProcessName", "Path")
    path = PureWindowsPath(image)
    subject = image or ("PowerShell script block" if block else "Unknown process")
    if e.get("activity_rule") == "Malicious verdict and execution":
        return subject, e["activity_reason"] + " " + ", ".join(e.get("supporting_refs", ()))
    verdict = value(e, "verdict")
    if verdict in ("malicious", "suspicious"):
        return subject, f"Imported {verdict} verdict. Verify the reporting source."
    cmd = value(e, "CommandLine", "command_line", "ScriptBlockText")
    if block:
        # Ignore literal export lists only. Keep expressions and the rest of the block visible.
        cmd = re.sub(r"""(?im)^\s*(?:cmdlets|functions|aliases|variables)toexport\s*=\s*@\(
                         (?:\s|,|'[\w.*?-]*'|"[\w.*?-]*")*\)""", "", cmd, flags=re.X)
    if block or path.stem in ("powershell", "pwsh"):
        if re.search(r"(?:^|\s)-(?:enc|encodedcommand)\s+\S", cmd):
            return subject, "Encoded PowerShell arguments. Check for approved automation."
        if (re.search(r"\b(?:invoke-expression|iex)\b", cmd)
                and re.search(r"\b(?:downloadstring|invoke-webrequest|invoke-restmethod|iwr|irm)\b", cmd)):
            return subject, "PowerShell contains both retrieval and evaluation indicators. Verify the script content."
    parent = PureWindowsPath(value(e, "ParentImage", "ParentProcessName", "parent_image"))
    if parent.name in ("winword.exe", "excel.exe", "powerpnt.exe") and path.name in (
            "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe"):
        return subject, f"Office application {parent.name} launched a script host. Verify document automation."
    return None


def process_checks(timeline, groups, coverage=None):
    from .process_identity import absolute, action_kind, actor_fields, pid, start_time

    category, title, minutes, advice = RULES["execution"]
    totals = {k: dict(title=v[0], recorded=0, usable=0, linked=0) for k, v in PROCESS_CHECKS.items()}
    counts = dict(sysmon=0, starts=0, guid=0, fallback=0, commands=0, flagged=0, actions=totals)
    if coverage is not None:
        coverage.update(counts)
        counts = coverage
    # Keep IDs scoped to a host. A repeated capture of a start is one lifetime.
    starts, by_guid, by_pid = defaultdict(lambda: defaultdict(set)), defaultdict(list), defaultdict(list)
    prepared = []
    for e in timeline:
        family = event_family(e)
        kind = value(e, "type").replace("_", " ")
        code = None
        if value(e, "provider", "Provider") in ("sysmon", "microsoft-windows-sysmon"):
            counts["sysmon"] += 1
            code = e.get("event_id")
        action = action_kind(e, family, kind, code, value)
        snapshot = kind == "running processes snapshot"
        if not action and not snapshot and e.get("event_id") != 4104 and kind != "powershell script block":
            continue
        host = value(e, "host", "computer", "Computer", "hostname")
        ts = e.get("timestamp_epoch")
        key = guid(e, "ProcessGuid", "ProcessGUID", "process_guid")
        number, image, created = None, "", None
        if family == "process" or snapshot:
            number = pid(value(e, "NewProcessId", "NewProcessID") if e.get("event_id") == 4688
                         else value(e, "ProcessId", "ProcessID", "PID", "pid", "process_id", "Id"))
            image = absolute(value(e, "NewProcessName", "Image", "image", "Path", "process"))
            raw = value(e, "StartTimeUtc", "ProcessStartTimeUtc", "process_start_time")
            created = start_time(raw) if raw or snapshot else ts
            if ts is None or (created is not None and created > ts):
                created = None
            if host and number and ts is not None:
                starts[host, number][created if created is not None else ts].add((image, key))
            counts["starts"] += 1
            counts["commands"] += bool(value(e, "CommandLine", "command_line"))
            if host and ts is not None and key:
                counts["guid"] += 1
            elif host and number and image and created is not None:
                counts["fallback"] += 1
        if action:
            actor, proc, path, stamp = actor_fields(e, action, value, guid)
            if action != "end":
                totals[action]["recorded"] += 1
                if host and ts is not None and (actor or (proc and path)):
                    totals[action]["usable"] += 1
            if host and ts is not None:
                row = (ts, action != "end", e["artifact_id"], action, actor, path, stamp)
                if actor:
                    by_guid[host, actor].append(row)
                if proc:
                    by_pid[host, proc].append(row)
        signal = execution_signal(e)
        if signal:
            counts["flagged"] += 1
            prepared.append((e, host, key, number, image, created, signal))

    boundaries = {k: sorted(times) for k, times in starts.items()}
    for e, host, key, number, image, created, (subject, reason) in prepared:
        ts = e.get("timestamp_epoch")
        candidates = {}
        valid = bool(host and key and ts is not None)
        if valid:
            reason += f" Host and process GUID {key}."
            for row in by_guid.get((host, key), ()):
                candidates[row[:3]] = row, "Process GUID"
        if host and number and image and created is not None:
            ident = host, number
            times = boundaries[ident]
            pos = bisect_right(times, created)
            stop = times[pos] if pos < len(times) else float("inf")
            identities = starts[ident][created]
            known = {g for _, g in identities if g}
            if len(known) <= 1 and all(p == image for p, _ in identities) and ts < stop:
                valid = True
                if not key:
                    reason += f" Fallback · PID {number}, creation time and full image path. Check for missing exit logs."
                for row in sorted(by_pid[ident]):
                    when, _, aid, action, actor, path, stamp = row
                    if when < created:
                        continue
                    if when >= stop or action == "end":
                        break
                    if actor and known and actor not in known:
                        break
                    if path != image or (stamp and start_time(stamp) != created):
                        continue
                    candidates.setdefault(row[:3], (row, "PID + path within observed lifetime"))
        if not valid:
            reason += " Missing or ambiguous process identity. Need host, time and a GUID or PID with creation time and full path."
        group = groups.setdefault(("execution", subject, _scope(e)), dict(rule="execution", category=category,
            title=title, minutes=minutes, advice=advice, subject=subject, links=[]))
        checks = {k: dict(title=t, advice=a, match_id=None, elapsed=None) for k, (t, a) in PROCESS_CHECKS.items()}
        link = dict(trigger_id=e["artifact_id"], context=host or "Unknown host", match_id=None, elapsed=None,
                    status="Unverified" if valid else "Insufficient data", reason=reason, checks=list(checks.values()))
        group["links"].append(link)
        for (when, _, aid, action, *_), method in sorted(candidates.values()):
            if when < ts:
                continue
            if action == "end" or when > ts + minutes * 60:
                break
            if when == ts or checks[action]["match_id"] is not None:
                continue
            checks[action].update(match_id=aid, elapsed=when-ts, method=method)
            totals[action]["linked"] += 1
            if link["match_id"] is None:
                link.update(match_id=aid, elapsed=when-ts, status="Candidate")



def predict(timeline, coverage=None):
    records = {e["artifact_id"]: e for e in timeline}
    # Only bridge a hostless browser artifact to a named process inside
    # the same indexed source when it contains a single known host.
    hosts = defaultdict(set)
    for e in timeline:
        scope = _scope(e)
        if scope and scope[0] == "host" and e.get("source_id") is not None:
            hosts[e["source_id"]].add(scope[1])
    candidates = defaultdict(list)
    triggers = []
    for e in timeline:
        scope, ts = _scope(e), e.get("timestamp_epoch")
        for rule, trigger, identity, subject in _observations(e):
            key = (rule, scope, identity) if scope and identity and ts is not None else None
            if trigger:
                triggers.append((rule, scope, key, subject, e))
            elif key:
                candidates[key].append((ts, e["artifact_id"]))
                sid = e.get("source_id")
                if rule == "download" and scope[0] == "host" and len(hosts.get(sid, ())) == 1:
                    candidates[rule, ("source", sid), identity].append((ts, e["artifact_id"]))
    for rows in candidates.values():
        rows.sort()

    groups = {}
    for rule, scope, key, subject, e in triggers:
        category, title, minutes, advice = RULES[rule]
        ts, aid = e.get("timestamp_epoch"), e["artifact_id"]
        context = (str(scope[1]) if scope and scope[0] == "host"
                   else f"Source #{scope[1]}" if scope else "Unknown source")
        # Group equivalent subjects for display only. Keep each original link.
        group_key = (rule, subject or "Missing identity", scope if scope and scope[0] == "host" else None)
        group = groups.setdefault(group_key, dict(rule=rule, category=category, title=title, advice=advice,
                                                  subject=group_key[1], minutes=minutes, links=[]))
        match, elapsed = None, None
        conflict = hash_match = False
        if key:
            rows = candidates.get(key, ())
            pos = bisect_right(rows, (ts, float("inf")))
            digest = _sha256(e) if rule == "download" else ""
            while pos < len(rows) and rows[pos][0] <= ts + minutes * 60:
                when, later = rows[pos]
                other = _sha256(records[later]) if digest else ""
                if other and digest != other:
                    conflict = True
                    pos += 1
                    continue
                elapsed, match = when - ts, later
                hash_match = bool(other)
                break
        status = "Candidate" if match is not None else "Unverified" if key else "Insufficient data"
        reason = {"login": "Account and available logon fields",
                  "download": "Full executable path", "usb": "Volume identifier"}[rule]
        if ts is None:
            reason = "Missing trigger timestamp"
        elif scope is None:
            reason = "Missing host and source ID"
        elif not key:
            reason += " unavailable"
        else:
            reason += " · same " + scope[0]
            if scope[0] == "source":
                reason += " only (host unverified)"
            if hash_match:
                reason += " · matching SHA-256"
            if conflict:
                reason += " · excluded conflicting SHA-256"
            if rule == "login":
                _, _, address, logon_type = key[2]
                if address:
                    reason += f" · IP {address}"
                if logon_type:
                    reason += f" · logon type {logon_type}"
                missing = [label for label, field in zip(("domain", "IP", "logon type"), key[2][1:]) if not field]
                if missing:
                    reason += " · missing " + ", ".join(missing)
        if rule == "download":
            reason = f"Imported {value(e, 'verdict')} verdict · {reason}"
        group["links"].append(dict(trigger_id=aid, match_id=match, elapsed=elapsed, status=status,
                                   context=context, reason=reason))

    process_checks(timeline, groups, coverage)

    def evidence_key(aid):
        row = records[aid]
        return (_scope(row), row["timestamp_epoch"], str(row.get("source_record_id") or ""),
                value(row, "provider"), value(row, "channel"), row.get("event_id"),
                value(row, "type"), value(row, "detail"), value(row, "process", "Image"),
                value(row, "ProcessGuid"), _account(row), _sha256(row), parse_remote(row))

    rank = {"Candidate": 0, "Unverified": 1, "Insufficient data": 2}
    scenarios = list(groups.values()) + list(remote_groups(timeline))
    for group in scenarios:
        links = group["links"]
        links.sort(key=lambda link: (rank[link["status"]], link["trigger_id"]))
        scopes = {link["context"] for link in links}
        matched = {evidence_key(check["match_id"]) for link in links for check in (link.get("checks") or [link])
                   if check["match_id"] is not None}
        group.update(links[0], count=len(links), matched=len(matched))
        if len(scopes) > 1:
            group["context"] = f"{len(scopes)} sources"
    return sorted(scenarios, key=lambda g: (g["rule"] != "execution", rank[g["status"]], g["category"], g["subject"], g["context"]))
