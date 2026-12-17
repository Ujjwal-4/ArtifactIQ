"""Session-scoped remote access checks and historical first-observation counts."""
from collections import Counter, defaultdict, deque
from ipaddress import ip_address
import re

WINDOW = 1800
MIN_HISTORY = 5
CHECKS = {
    "access": ("Session opened", "Check session audit records. Authentication alone does not show a shell was opened."),
    "execution": ("Command or process", "Inspect the executable, parent and command audit. Scheduled automation can be routine."),
    "transfer": ("File transfer", "Verify direction, byte count and destination against transfer logs. A transfer need not be unauthorized."),
    "privilege": ("Privilege activity", "Compare privileges with the approved role. Windows 4672 records assignment, not escalation."),
    "change": ("Account or startup change", "Check key, account, task and service changes against maintenance records."),
    "connection": ("Outbound connection", "Check destination and process ownership against known administration routes."),
    "share": ("Network share access", "Review share and object audit records. Share access alone cannot establish a copy."),
}
SSH_ACTIONS = {
    "session opened": "access", "shell opened": "access", "command executed": "execution",
    "process created": "execution", "file transfer": "transfer", "file uploaded": "transfer",
    "file downloaded": "transfer", "sftp upload": "transfer", "sftp download": "transfer",
    "sudo session opened": "privilege", "privilege granted": "privilege",
    "authorized keys changed": "change", "account created": "change",
    "outbound connection": "connection", "session closed": "end", "logout": "end",
}
WIN_ACTIONS = {4688: "execution", 4672: "privilege", 5140: "share", 4720: "change",
               4697: "change", 4698: "change", 4634: "end", 4647: "end"}
AUTH = re.compile(r"(Accepted|Failed) \S+ for (?:invalid user )?(\S+) from (\S+) port \d+\b", re.I)


def field(e, *keys):
    for key in keys:
        v = str(e.get(key) or "").strip()
        if v.casefold() not in ("", "-", "none", "unknown", "null", "n/a", "(null)"):
            return v
    return ""


def parse(e):
    """Return protocol, action, account, session, peer. Never infer SSH from a port."""
    kind = field(e, "type").lower().replace("_", " ")
    code = e.get("event_id")
    provider = field(e, "provider", "Provider").lower()
    if (kind.startswith("ssh ") or field(e, "protocol").lower() == "ssh"
            or provider in ("sshd", "openssh", "openssh-server")):
        kind = kind.removeprefix("ssh ")
        user = field(e, "user", "username", "account")
        peer = field(e, "source_ip", "ip", "src_ip")
        action = SSH_ACTIONS.get(kind)
        if kind in ("login success", "login successful", "successful login", "accepted", "logon"):
            action = "start"
        elif kind in ("login failed", "login failure", "failed login", "failed logon"):
            action = "failed"
        elif not action:
            message = field(e, "payload", "message", "detail")
            match = AUTH.match(message)
            if match:
                outcome, user, peer = match.groups()
                action = "start" if outcome.lower() == "accepted" else "failed"
        try:
            peer = str(ip_address(peer))
        except ValueError:
            peer = ""
        return "SSH", action, user, field(e, "session_id", "session", "SessionId"), peer
    if code not in WIN_ACTIONS and code != 4624:
        return None
    if provider and provider not in ("microsoft-windows-security-auditing", "security"):
        return None
    target = code in (4624, 4634)
    protocol = "Windows"
    if code == 4624:
        protocol = {"10": "RDP", "3": "Network logon"}.get(field(e, "LogonType", "logon_type"))
        if not protocol:
            return None
    prefix = "Target" if target else "Subject"
    user = field(e, prefix+"UserName", "user").casefold()
    domain = field(e, prefix+"DomainName", "domain").casefold()
    sid = field(e, prefix+"LogonId", "logon_id").lower()
    if re.fullmatch(r"0x[0-9a-f]{1,16}|[0-9]{1,20}", sid):
        number = int(sid, 16 if sid.startswith("0x") else 10)
        sid = hex(number) if 0 < number < 2**64 else ""
    else:
        sid = ""
    return protocol, WIN_ACTIONS.get(code, "start"), (domain, user), sid, ""


def remote_groups(timeline):
    # Finish each training window before using it. Repeated acquisitions retain
    # their artifact links but contribute only one session to the baseline.
    active, failures, groups = {}, defaultdict(deque), {}
    pending, counts = defaultdict(deque), defaultdict(Counter)
    seen = {}
    events = [(e, parsed) for e in timeline if (parsed := parse(e)) and parsed[1]]
    # Apply session boundaries before considering other records at the same instant.
    events.sort(key=lambda pair: (pair[0]["timestamp_epoch"] is None, pair[0]["timestamp_epoch"] or 0,
                                  {"start": 0, "end": 1}.get(pair[1][1], 2)))
    for e, parsed in events:
        protocol, action, user, sid, peer = parsed
        host = field(e, "host", "computer", "Computer", "hostname").casefold()
        ts, aid = e["timestamp_epoch"], e["artifact_id"]
        ssh = protocol == "SSH"
        account = user if ssh else "\\".join(filter(None, user))
        session = (host, "SSH" if ssh else "Windows", sid)
        valid = bool(host and sid and (user if ssh else user[1]) and ts is not None)
        identity = (host, user, peer)
        if action not in ("start", "failed"):
            row = active.get(session)
            if not row or ts is None or ts < row["time"]:
                continue
            if action == "end" or ts > row["time"] + WINDOW:
                active.pop(session)
            elif (valid and user == row["user"] and ts > row["time"]
                  and not (peer and row["peer"] and peer != row["peer"])):
                row["hits"].setdefault(action, (ts, aid))
            continue
        if ssh and host and user and peer and ts is not None:
            queue = failures[identity]
            while queue and queue[0]["time"] < ts - 900:
                queue.popleft()
            if action == "start":
                while queue and queue[0]["time"] < ts:
                    queue.popleft()["hits"]["login"] = (ts, aid)
        if action == "failed":
            valid = bool(host and user and peer and ts is not None)
            row = dict(time=ts, hits={}, prior={}, valid=valid)
            if valid:
                queue.append(row)
        else:
            cohort = (host, protocol)
            history = counts[cohort]
            backlog = pending[cohort]
            while ts is not None and backlog and backlog[0]["time"] + WINDOW < ts:
                past = backlog.popleft()
                if not past["valid"]:
                    continue
                first = min((t for t, _ in past["hits"].values()), default=None)
                actions = [k for k, (t, _) in past["hits"].items() if t == first]
                history[actions[0] if len(actions) == 1 else "none_or_tied"] += 1
            key = (session, ts, user, protocol, peer)
            row = seen.get(key) if valid else None
            if row is None:
                row = dict(time=ts, hits={}, prior=dict(history) if ts is not None else {},
                           valid=valid, user=user, peer=peer)
                if ts is not None and host and sid:
                    old = active.get(session)
                    if old and old["time"] == ts:
                        old["valid"] = row["valid"] = False
                    elif valid:
                        seen[key] = active[session] = row
                        backlog.append(row)
                    else:
                        active.pop(session, None)
        subject = account or "Unknown account"
        context = host or "Missing host"
        group = groups.setdefault((protocol, action, context, subject), dict(
            category=protocol, subject=subject, rule="remote_"+action, links=[],
            title="SSH authentication may succeed" if action == "failed" else "What could follow this logon?",
            minutes=15 if action == "failed" else 30,
            advice=("Check whether the account owner retried. After acceptance, verify session opening, "
                    "command execution and transfers in the SSH session records." if action == "failed" else
                    "Check the account owner, source and approved access schedule. A successful login can be legitimate.")))
        group["links"].append(dict(trigger_id=aid, context=context, row=row, sid=sid, peer=peer))

    for group in groups.values():
        failed = group["rule"] == "remote_failed"
        ssh = group["category"] == "SSH"
        for link in group["links"]:
            row = link.pop("row")
            hits = row["hits"] if row["valid"] else {}
            prior = row["prior"]
            total = sum(prior.values())
            link["history"] = total
            link["checks"] = []
            if not failed:
                options = ("access", "execution", "transfer", "privilege", "change", "connection") if ssh else (
                    "execution", "share", "privilege", "change")
                for k in sorted(options, key=lambda k: -prior.get(k, 0) if total >= MIN_HISTORY else 0):
                    title, note = CHECKS[k]
                    when, later = hits.get(k, (None, None))
                    link["checks"].append(dict(title=title, advice=note, first=prior.get(k, 0),
                        match_id=later, elapsed=when-row["time"] if later is not None else None))
            when, later = min(hits.values(), default=(None, None))
            reason = ("Host, account and source IP" if failed else
                      "Host, account and SSH session ID" if ssh else "Host, account, domain and Windows logon ID")
            if not row["valid"]:
                reason += " required with a timestamp. Missing or ambiguous identity."
            elif not failed:
                reason += " · " + link["sid"]
            if link["peer"]:
                reason += " · IP " + link["peer"]
            link.update(reason=reason, match_id=later, elapsed=when-row["time"] if later is not None else None,
                        status="Candidate" if hits else "Unverified" if row["valid"] else "Insufficient data")
        yield group
