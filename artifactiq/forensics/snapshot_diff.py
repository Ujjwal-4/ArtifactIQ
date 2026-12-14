"""Compare observations within one host and collector, retaining artifact references."""
import json
from collections import defaultdict
from datetime import datetime, timezone

FIELDS = {
    "Running processes": (("Id", "StartTimeUtc"), ("ProcessName", "WorkingSet64", "HandleCount")),
    "Services": (("Name",), ("DisplayName", "State")),
    "TCP connections": (("LocalAddress", "LocalPort", "RemoteAddress", "RemotePort", "OwningProcess"), ("State",)),
}


def captures(case):
    groups = {}
    for art in case.rows("SELECT a.id,a.details,a.type,a.file_id,s.name FROM artifacts a JOIN sources s "
                         "ON a.source_id=s.id WHERE a.category='Live snapshots' ORDER BY a.id"):
        scope = art["type"].removesuffix(" snapshot")
        if scope not in FIELDS:
            continue
        row = json.loads(art["details"])
        host = str(row.get("computer") or "").strip().casefold()
        try:
            stamp = datetime.fromisoformat(row["timestamp"].replace("Z", "+00:00"))
            if not host or stamp.tzinfo is None:
                continue
        except (KeyError, ValueError, AttributeError):
            continue
        key = (scope, host, stamp.astimezone(timezone.utc), art["file_id"])
        group = groups.setdefault(key, dict(scope=scope, host=host, time=key[2], source=art["name"], rows=[]))
        if row.get("empty_snapshot") is not True:
            group["rows"].append((art["id"], row))
    return sorted(groups.values(), key=lambda c: c["time"])


def _process_changes(before, after):
    sides = []
    for capture in (before, after):
        grouped = defaultdict(list)
        for ref, row in capture["rows"]:
            pid = str(row["Id"]).strip() if row.get("Id") is not None else ""
            grouped[pid].append((ref, row))
        sides.append(grouped)
    result = []
    left, right = sides
    for pid in sorted(left.keys() | right.keys()):
        old, new = left[pid], right[pid]
        def label(row):
            return f"{row.get('ProcessName') or 'Unknown process'} · PID {pid or 'unknown'}"
        if not pid or len(old) > 1 or len(new) > 1:
            for side, records in (("Before", old), ("After", new)):
                for ref, row in records:
                    result.append(("Uncertain", label(row), f"{side} capture has a missing or duplicate PID",
                                   ref if side == "Before" else None, ref if side == "After" else None))
            continue
        if old and new:
            a, b = old[0][1], new[0][1]
            start_a, start_b = a.get("StartTimeUtc"), b.get("StartTimeUtc")
            if not start_a or not start_b:
                missing = "both captures" if not start_a and not start_b else ("before capture" if not start_a else "after capture")
                details = f"PID in both captures. Start time unavailable in {missing}."
                if a.get("ProcessName") != b.get("ProcessName"):
                    details += f" Name: {a.get('ProcessName')} → {b.get('ProcessName')}."
                result.append(("Uncertain", label(b), details, old[0][0], new[0][0]))
                continue
            if start_a == start_b:
                changes = [f"{f}: {a.get(f)} → {b.get(f)}" for f in FIELDS["Running processes"][1]
                           if a.get(f) != b.get(f)]
                if changes:
                    result.append(("Changed", label(b), " · ".join(changes), old[0][0], new[0][0]))
                continue
        if old:
            result.append(("Disappeared", label(old[0][1]), "Only in the earlier capture", old[0][0], None))
        if new:
            result.append(("Appeared", label(new[0][1]), "Only in the later capture", None, new[0][0]))
    order = {"Appeared": 0, "Disappeared": 1, "Changed": 2, "Uncertain": 3}
    return sorted(result, key=lambda r: (order[r[0]], r[1].casefold()))


def compare(before, after):
    if (before["scope"], before["host"]) != (after["scope"], after["host"]) or before["time"] >= after["time"]:
        raise ValueError("Choose a later capture of the same category and host.")
    keys, fields = FIELDS[before["scope"]]
    if before["scope"] == "Running processes":
        return _process_changes(before, after)
    result = []
    sides = []
    for capture in (before, after):
        index = defaultdict(list)
        for ref, row in capture["rows"]:
            key = tuple(str(row.get(k) if row.get(k) is not None else "").strip().casefold() for k in keys)
            index[key].append((ref, row))
        sides.append(index)
    left, right = sides
    for key in sorted(left.keys() | right.keys()):
        old, new = left[key], right[key]
        label = " · ".join(key)
        if "" in key or len(old) > 1 or len(new) > 1:
            for records, side in ((old, "Before"), (new, "After")):
                for ref, row in records:
                    result.append(("Uncertain", label, side + ": incomplete or ambiguous identity",
                                   ref if side == "Before" else None, ref if side == "After" else None))
            continue
        a, b = old[0] if old else (None, {}), new[0] if new else (None, {})
        description = (b[1] or a[1]).get("ProcessName", "")
        if a[0] and b[0]:
            changes = [f"{f}: {a[1].get(f)} → {b[1].get(f)}" for f in fields if a[1].get(f) != b[1].get(f)]
            if not changes:
                continue
            description = " · ".join(changes)
        state = "Changed" if old and new else "Appeared" if new else "Disappeared"
        result.append((state, label, description, a[0], b[0]))
    return result
