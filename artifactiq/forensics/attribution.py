"""Bounded YARA attribution for flat Windows x64 images. Never persist matched bytes."""
from collections import defaultdict
import json
import ntpath
from pathlib import Path
import sys
import tempfile
import time

from .authenticode import verify_signature
from .discrepancy import _alive, _number, _time, _walk
from .fsimage import Cancelled, EvidenceReader
from .memory import load_result
from .volatile import run_command

PAGE = 4096
MAX_PAGES = 4096


def map_pages(path, symbols, frames, cancel):
    if not frames or path.stat().st_size < 1024 ** 2:
        return {}, "No mappable pages or image too small for Windows."
    with tempfile.TemporaryDirectory(prefix="ArtifactIQ-pages-") as tmp:
        (Path(tmp) / "frames.json").write_text(json.dumps(sorted(frames)))
        args = [sys.executable, "-P", str(Path(__file__).with_name("page_owner.py").resolve()),
                str(path.resolve()), str(Path(symbols).resolve()) if symbols else ""]
        try:
            data = json.loads(run_command(args, cancel, cwd=tmp, timeout=420))
        except (OSError, ValueError):
            return {}, "Mapping unavailable. Check Volatility 3, local symbols and flat Windows x64 format."
        return {int(k): v for k, v in data["pages"].items()}, (
            f"Resident mappings · {data['checked']} processes checked · {data['failed']} mapping errors")


def saved_context(case, file_id, digest):
    rows = {}
    runs = {}
    for plugin, run in case.conn().execute(
            "SELECT plugin,MAX(id) FROM memory_runs WHERE file_id=? AND image_sha256=? GROUP BY plugin",
            (file_id, digest)):
        name = plugin.split(".")[-1]
        if plugin not in ("windows.pstree.PsTree", "windows.netscan.NetScan", "windows.info.Info"):
            continue
        try:
            rows[name] = json.loads(load_result(case, run)["result_json"])
            runs[name] = run
        except ValueError:
            continue
    capture = next((_time(r["Value"]) for r in rows.get("Info", []) if r.get("Variable") == "SystemTime"), None)
    return list(_walk(rows.get("PsTree", []))), rows.get("NetScan"), capture, runs


def enrich(owner, context):
    tree, network, capture, runs = context
    identity = [r for r in tree if _number(r.get("PID")) == owner["pid"]
                and _number(r.get("Offset(V)")) == owner["object_address"] & ((1 << 48) - 1)
                and str(r.get("ImageFileName")).casefold() == owner["name"].casefold()]
    result = dict(owner, runs=runs, network="Unavailable · run all offline for this image")
    if len(identity) != 1:
        return result
    row = identity[0]
    result["path"] = row.get("Path") or owner["path"]
    if network is None or not _alive(row, capture):
        return result
    links = []
    for e in network:
        at = _time(e.get("Created"))
        if not at or at > capture or not _alive(row, at):
            continue
        if _number(e.get("PID")) != owner["pid"] or str(e.get("Owner")).casefold() != owner["name"].casefold():
            continue
        if sum(_number(p.get("PID")) == owner["pid"] and _alive(p, at) for p in tree) != 1:
            continue
        links.append(" ".join(str(e.get(k) or "-") for k in ("Proto", "LocalAddr", "LocalPort", "ForeignAddr",
                                                             "ForeignPort", "State", "Created")))
    result["network"] = f"{len(links)} endpoints matched by PID, name and lifetime" + "".join(
        "\n    " + line for line in links[:8])
    return result


def signature(case, path, progress, cancel):
    if not path or not ntpath.isabs(path) or not path.lower().endswith(".exe"):
        return "Unavailable · no executable path"
    candidates = []
    for f in case.conn().execute("SELECT * FROM files WHERE name=? COLLATE NOCASE AND deleted=0 AND is_dir=0",
                                 (ntpath.basename(path),)):
        source = case.get_source(f["source_id"])
        if source["kind"] not in ("file", "folder") or not (f["sha256"] or source["kind"] == "file" and source["sha256"]):
            continue
        if ntpath.normcase(str(EvidenceReader.local_path(source, f))) == ntpath.normcase(ntpath.normpath(path)):
            candidates.append((source, f))
    if len(candidates) != 1:
        return "Unavailable · need one hashed indexed executable at the observed path"
    try:
        s = verify_signature(EvidenceReader(), *candidates[0], progress, cancel)
    except (ValueError, OSError):
        return "Unavailable · indexed signature or integrity check failed"
    return (f"Indexed file only · {s['Status']} · {s.get('Publisher') or 'Unknown publisher'} · "
            f"SHA-256 {s['SHA-256']} · memory bytes may differ")


def attribute(case, f, path, digest, matches, rules, symbols, progress, cancel):
    import yara
    offsets = defaultdict(dict)
    pages = defaultdict(set)
    truncated = set()
    for m in matches:
        for string in m.strings:
            for instance in string.instances:
                frame = instance.offset // PAGE
                if len(pages) >= MAX_PAGES and frame not in pages or len(offsets[m.rule]) >= 2048:
                    truncated.add(m.rule)
                    break
                pages[frame].add(m.rule)
                offsets[m.rule].setdefault(frame, instance.offset)
    progress(f"Checking {len(pages):,} pages for patterns that occur together…")
    local = defaultdict(dict)
    end = time.monotonic() + 120
    with path.open("rb") as stream:
        for frame, names in pages.items():
            if cancel():
                raise Cancelled()
            if time.monotonic() > end:
                truncated.update(names)
                continue
            stream.seek(frame * PAGE)
            try:
                subset = rules.match(data=stream.read(PAGE), timeout=2)
            except yara.Error:
                truncated.update(names)
                continue
            for m in subset:
                if m.rule in names:
                    local[m.rule][frame] = [s.identifier for s in m.strings][:12]
    flat = path.suffix.lower() in (".raw", ".mem")
    wanted = {frame for group in local.values() for frame in group}
    if flat:
        progress("Mapping matching pages to Windows processes offline…")
        owners, status = map_pages(path, symbols, wanted, cancel)
    else:
        owners, status = {}, "Container offsets only · physical mapping requires flat .raw or .mem"
    context = saved_context(case, f["id"], digest) if owners else None
    cache = {}
    result = {}
    for m in matches:
        grouped = local[m.rule]
        locations = []
        frames = sorted(offsets[m.rule], key=lambda k: (k not in grouped, not owners.get(k), k))
        for frame in frames[:12]:
            offset = offsets[m.rule][frame]
            location = dict(offset=hex(offset), identifiers=grouped.get(frame, []), processes=[])
            for owner in owners.get(frame, [])[:8] if frame in grouped else []:
                key = owner["object_address"]
                if key not in cache:
                    info = enrich(owner, context)
                    info["signature"] = signature(case, info["path"], progress, cancel)
                    cache[key] = info
                location["processes"].append(dict(cache[key], virtual=hex(owner["virtual"] + offset % PAGE)))
            location["mapping_count"] = len(owners.get(frame, [])) if frame in grouped else 0
            locations.append(location)
        result[m.rule] = assess(locations, len(frames), len(grouped), flat, status, m.rule in truncated)
    return result


def assess(locations, total, together, flat, status, partial):
    procs = [p for loc in locations for p in loc["processes"]]
    notes = [status]
    label = "Unattributed"
    if not total:
        notes.append("No string offsets were returned.")
    elif not together:
        notes.append("No single tested page satisfied the rule. Patterns may span unrelated regions.")
    else:
        notes.append("The rule also matched within a 4 KiB page. This does not establish execution.")
    if procs:
        label = "Review mapping"
        if any(loc["mapping_count"] > 1 for loc in locations):
            notes.append("Shared page · multiple mappings, no unique owner.")
        if any(p["name"].casefold() == "msmpeng.exe" and
               "\\windows defender\\" in ntpath.normcase(p["path"]) for p in procs):
            notes.append("Possible antivirus false positive · Defender may hold signatures or inspected data. "
                         "A name and path alone cannot verify the process.")
            if all(p["name"].casefold() == "msmpeng.exe" for p in procs):
                label = "Possible AV match"
    if together > sum(bool(loc["processes"]) for loc in locations):
        notes.append("Some matching pages have no displayed mapping and remain unresolved.")
    if partial or total > len(locations):
        notes.append("Limited results · only sampled offsets are shown.")
    return dict(assessment=label, reasons=notes, flat=flat, page_count=total, together=together,
                partial=partial, locations=locations)


def describe(data):
    lines = [data["assessment"], *data["reasons"],
             f"Rule matched independently on {data['together']} of {data['page_count']} sampled pages"]
    for loc in data["locations"]:
        kind = "Physical (flat image)" if data["flat"] else "File offset"
        lines.extend(["", f"{kind} {loc['offset']} · {' '.join(loc['identifiers']) or 'string offset only'}"])
        for p in loc["processes"]:
            lines.extend([f"{p['name']} · PID {p['pid']} · virtual {p['virtual']}",
                          f"Path · {p['path'] or 'Unavailable'}", f"Signature · {p['signature']}",
                          f"NetScan · {p['network']}", "Saved runs · " + ", ".join(
                              f"{k} #{v}" for k, v in p["runs"].items())])
        if loc["mapping_count"] > len(loc["processes"]):
            lines.append("Additional shared mappings omitted.")
    return "\n".join(lines)
