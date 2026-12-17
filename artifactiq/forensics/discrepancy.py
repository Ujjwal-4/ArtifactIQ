"""Cross-check saved Windows memory observations without rereading the dump."""
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
import ntpath

from .memory import PLUGINS, load_result, validate_rows


LEVELS = ("Suspicious", "Review", "Terminated", "Consistent")
SYSTEM_IMAGES = {"services.exe", "lsass.exe", "svchost.exe", "csrss.exe", "smss.exe", "winlogon.exe"}


def _time(value):
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc) if dt.tzinfo else None
    except (ValueError, OverflowError):
        return None


def _number(value):
    try:
        return int(str(value), 0)
    except ValueError:
        return None


def _walk(rows):
    for row in rows:
        yield row
        yield from _walk(row.get("__children", []))


def _identity(row):
    return (_number(row.get("PID")), str(row.get("ImageFileName") or "").casefold(),
            _time(row.get("CreateTime")), _number(row.get("Offset(V)")))


def _alive(row, at):
    start = _time(row.get("CreateTime"))
    end = _time(row.get("ExitTime"))
    return (at and start and start <= at and
            (not row.get("ExitTime") or (end and at <= end)))


def compare(info, listed, tree, scanned, endpoints):
    system = {r.get("Variable"): r.get("Value") for r in info}
    captured = _time(system.get("SystemTime"))
    root = str(system.get("NtSystemRoot") or "").casefold()
    if not captured or not listed or not tree or not scanned:
        raise ValueError("Comparison requires SystemTime and nonempty PsList, PsTree and PsScan results.")
    groups = defaultdict(dict)
    ambiguous = set()
    for source, rows in (("PsList", listed), ("PsTree", tree), ("PsScan", scanned)):
        for row in _walk(rows):
            key = _identity(row)
            if source in groups[key]:
                ambiguous.add(key)
            groups[key][source] = row

    by_pid = defaultdict(list)
    for key in groups:
        by_pid[key[0]].append(key)

    def candidates(pid, at):
        if pid is None or not at or at > captured:
            return []
        return [k for k in by_pid[pid] if k not in ambiguous and
                all(_alive(r, at) for r in groups[k].values())]

    links = Counter()
    for endpoint in endpoints:
        owner = str(endpoint.get("Owner") or "").casefold()
        matches = [k for k in candidates(_number(endpoint.get("PID")), _time(endpoint.get("Created")))
                   if owner and k[1] == owner]
        if len(matches) == 1:
            links[matches[0]] += 1

    results = []
    for key, sources in groups.items():
        pid, name, start, offset = key
        row = next(iter(sources.values()))
        end = _time(row.get("ExitTime"))
        threads = _number(row.get("Threads"))
        ppid = _number(row.get("PPID"))
        parents = [k for k in candidates(ppid, start) if k != key]
        parent = parents[0][1] if len(parents) == 1 else ""
        path = str(sources.get("PsTree", {}).get("Path") or "")
        missing = [s for s in ("PsList", "PsTree", "PsScan") if s not in sources]
        scan_only = set(sources) == {"PsScan"}
        level = "Consistent"
        reasons = []
        conflict = any(len({r.get(field) for r in sources.values()}) > 1
                       for field in ("ExitTime", "PPID", "Threads"))
        if key in ambiguous or not name or pid is None or not start or not offset or conflict:
            level = "Review"
            reasons.append("Incomplete, duplicate or conflicting process identity or state.")
        elif start > captured or (row.get("ExitTime") and (not end or not start <= end <= captured)):
            level = "Review"
            reasons.append("Process timestamps are invalid or outside the capture window.")
        elif end and threads == 0:
            level = "Terminated"
            reasons.append(("PsScan only. " if scan_only else "") +
                           "Exit recorded by capture time with zero threads. Likely a retained process record.")
        elif scan_only and not end and threads is not None and threads > 0 and not any(
                other != key and (other[3] == offset or other[2] == start or not other[2])
                for other in by_pid[pid]):
            level = "Suspicious"
            reasons.append(f"PsScan found {threads} threads and no exit time. Absent from PsList and PsTree. "
                           "Check for incomplete capture or concealment.")
        elif missing or end or threads is None or threads <= 0:
            level = "Review"
            if missing:
                reasons.append("Missing from " + ", ".join(missing) + ".")
            if end:
                reasons.append("Exit recorded but thread count does not confirm termination.")
            elif not threads:
                reasons.append("No exit time and zero or unknown threads. Activity is uncertain.")
            else:
                reasons.append("Check process identity and capture coverage.")

        if name in SYSTEM_IMAGES and path and root:
            normalized = ntpath.normpath(path).casefold().replace("\\systemroot\\", root + "\\", 1)
            if ntpath.splitdrive(normalized)[0] and normalized not in {
                    ntpath.join(root, folder, name) for folder in ("system32", "syswow64")}:
                level = "Suspicious"
                reasons.append("Windows system process name with an unexpected executable path. Verify the file.")
        if name == "svchost.exe" and parent and parent != "services.exe":
            if level != "Suspicious":
                level = "Review"
            reasons.append(f"Unexpected service host parent {parent}. Check service launch history.")
        if not reasons:
            reasons.append("Identity agrees across PsList, PsTree and PsScan.")
        if links[key]:
            reasons.append(f"{links[key]} NetScan rows match PID, owner and lifetime.")
        results.append({"Assessment": level, "Process": row.get("ImageFileName") or "Unknown",
                        "PID": pid, "Why": " ".join(reasons), "Parent": parent or "Unresolved",
                        "PPID": ppid, "NetScan matches": links[key], "Threads": threads,
                        "Created (UTC)": start.isoformat() if start else "",
                        "Exited (UTC)": end.isoformat() if end else "",
                        "Sources": ", ".join(sources), "Path": path, "Offset(V)": offset})
    results.sort(key=lambda r: (LEVELS.index(r["Assessment"]), r["Process"].casefold(), r["PID"] or 0))
    return {"capture_utc": captured.isoformat(), "counts": dict(Counter(r["Assessment"] for r in results)),
            "unlinked_endpoints": len(endpoints) - sum(links.values()), "processes": results}


def analyze_saved(case, file_id, digest):
    latest = {r["plugin"]: r["id"] for r in case.rows(
        "SELECT plugin, MAX(id) AS id FROM memory_runs WHERE file_id=? AND image_sha256=? GROUP BY plugin",
        (file_id, digest))}
    missing = [name for name, plugin in PLUGINS.items() if plugin not in latest]
    if missing:
        raise ValueError("Missing results for this image. Run " + ", ".join(missing) + " or Run all offline.")
    inputs = {}
    datasets = []
    for plugin in PLUGINS.values():
        run = load_result(case, latest[plugin])
        rows = json.loads(run["result_json"])
        validate_rows(rows)
        datasets.append(rows)
        inputs[plugin] = {"id": run["id"], "sha256": run["result_sha256"]}
    return {"image_sha256": digest, "runs": inputs, **compare(*datasets)}
