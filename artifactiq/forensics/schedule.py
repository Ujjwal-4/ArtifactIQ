"""Independent monitor tasks. Event and process reads never modify the case."""
from collections import Counter
from datetime import datetime
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from .live_monitor import poll, PS, SYSMON
from .rule_scan import scan, load_scan
from .sigma_rules import applies, compile_sigma
from .snapshot_diff import compare
from .volatile import collect

PRESETS = {"Project demonstration": 1, "Regular monitoring": 5,
           "Low-resource monitoring": 15, "Periodic investigation": 60}


def trusted_rule(path, expected=None):
    with Path(path).open("rb") as stream:
        raw = stream.read(2 * 1024 * 1024 + 1)
    if not raw or len(raw) > 2 * 1024 * 1024:
        raise ValueError("Choose a nonempty rule file up to 2 MiB.")
    digest = hashlib.sha256(raw).hexdigest()
    if expected and digest != expected:
        raise ValueError("Rules changed. Stop and reselect the trusted file.")
    return raw.decode("utf-8-sig"), digest


def processes(previous, cancel):
    with TemporaryDirectory(prefix="ArtifactIQ-processes-") as tmp:
        info = collect("Running processes", Path(tmp), lambda _: None, cancel)
        rows = json.loads((Path(tmp) / info["path"]).read_text(encoding="utf-8"))
    if not rows or rows[0].get("empty_snapshot"):
        raise ValueError("Empty process snapshot. Keeping the previous baseline.")
    current = dict(scope="Running processes", host=info["collection_host"],
                   time=datetime.fromisoformat(info["started_utc"]), rows=list(enumerate(rows)))
    changes = compare(previous, current) if previous else []
    counts = Counter(item[0] for item in changes)
    summary = f"{len(rows)} processes · " + (", ".join(f"{n} {kind.lower()}" for kind, n in counts.items())
                                           or ("no changes" if previous else "baseline"))
    details = [f"{kind} · {label} · {why}" for kind, label, why, *_ in changes]
    return current, summary, details


def live_sigma(rule, cursors, since, cancel):
    text, digest = trusted_rule(*rule)
    compiled = compile_sigma(text)
    channels = set()
    for src, _, _ in compiled:
        service = src.get("service")
        if service:
            channels.add({"powershell": PS, "sysmon": SYSMON}.get(service, service.title()))
        elif src["category"] == "ps_script":
            channels.add(PS)
        else:
            channels.add(SYSMON)
            if src["category"] in ("process_creation", "network_connection", "process_termination"):
                channels.add("Security")

    levels = {}
    def match(event):
        fields = {k.lower(): v for k, v in event["data"].items()}
        fields.update(eventid=event["eid"], provider=event["provider"], computer=event["computer"],
                      channel=event["channel"], eventrecordid=event["record_id"])
        if event["eid"] == "4688":
            fields["image"] = fields.get("newprocessname")
            fields["parentimage"] = fields.get("parentprocessname") or fields.get("processname")
        hits = [info for src, predicate, info in compiled if applies(src, fields) and predicate(fields)]
        if not hits:
            return ""
        levels[event["channel"], int(event["record_id"])] = any(
            h["level"].lower() in ("high", "critical") for h in hits)
        return "Sigma · " + " / ".join(f"{h['level']} · {h['rule']}" for h in hits)[:1024]

    positions, alerts, status, more = poll(cursors, since, cancel, matcher=match, channels=sorted(channels))
    elevated = [a for a in alerts if levels[a["channel"], a["record"]]]
    return positions, alerts, status, more, elevated, digest


def file_sources(case):
    return {row[0] for row in case.rows(
        "SELECT s.id FROM sources s WHERE s.status='ready' AND EXISTS "
        "(SELECT 1 FROM files f WHERE f.source_id=s.id AND f.deleted=0 AND f.is_dir=0 "
        "AND lower(coalesce(f.ext,'')) NOT IN ('mem','raw','vmem','dmp'))")}


def scan_new(case, sources, rule, progress, cancel):
    results = []
    for sid in sorted(sources):
        run = scan(case, sid, "YARA files", rule[0], progress, cancel, expected_rule_hash=rule[1])
        data = load_scan(case, run)
        results.append((sid, run, data["matches"], data["skipped"], data["errors"]))
    return results
