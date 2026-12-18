"""Targeted Windows acquisition into a new, case-local evidence directory."""
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from ..core.custody import snapshot, companion
from .event_reader import LOGIN_QUERY, export_events, native_events
from .fsimage import Cancelled, EvidenceReader
from .ingest import hash_file, ingest_source
from .live_registry import capture_registry
from .volatile import RAM_CAPTURE, RAM_IMPORT, SNAPSHOTS, collect

CHANNELS = {
    "Windows event logs": ("Application", "System", "Security", "Microsoft-Windows-PowerShell/Operational"),
    "Sysmon logs": ("Microsoft-Windows-Sysmon/Operational",),
    "Login activity": ("Security",),
}
CAPABILITIES = (*SNAPSHOTS, *CHANNELS, "Registry", "USB history", "Browser history", "File metadata")


def candidates(capability):
    windows = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    logs = windows / "System32/winevt/Logs"
    if capability in CHANNELS:
        for channel in CHANNELS[capability]:
            name = channel.replace("/", "%4") + ".evtx"
            yield logs / name, Path("eventlogs") / name
    elif capability == "USB history":
        yield windows / "INF/setupapi.dev.log", Path("USB/setupapi.dev.log")
    elif capability == "Browser history":
        local = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData/Local"))
        for browser, subdir in (("Chrome", "Google/Chrome"), ("Edge", "Microsoft/Edge"), ("Brave", "BraveSoftware/Brave-Browser")):
            root = local / subdir / "User Data"
            for profile in [root / "Default", *root.glob("Profile *")]:
                yield profile / "History", Path(browser) / profile.name / "History"


def _export_channel(src, dest, scope, record, progress, cancel):
    channel = src.stem.replace("%4", "/")
    query = LOGIN_QUERY if scope == "Login activity" else "*"
    record.update(source=channel, method="EvtExportLog", query=query)
    partial = dest.with_suffix(".partial.evtx")
    try:
        export_events(channel, partial, query)
        if cancel():
            raise Cancelled()
        with native_events(partial, cancel) as (count, _):
            record["records"] = count
        if not count:
            record.update(status="empty", error="No matching events were returned by this channel.")
            return
        progress(f"Verifying {channel} · {count:,} events…")
        digest = hash_file(partial, cancel=cancel)
        partial.rename(dest)
        record.update(status="acquired", sha256=digest)
    except Cancelled:
        record.update(status="cancelled")
        raise
    except OSError as exc:
        code = getattr(exc, "winerror", None)
        if code == 15007:
            message = "Channel unavailable on this computer."
            if scope == "Sysmon logs":
                message = ("Windows could not find the Sysmon Operational channel. Check whether Sysmon "
                           "is installed or import a saved Sysmon EVTX via Add Data Source.")
        elif isinstance(exc, PermissionError) or code == 5:
            message = ("Access denied. Check Windows log permissions and the case folder. "
                       "Use an authorized administrator account or import an exported EVTX file.")
        else:
            message = str(exc)
        record.update(status="unavailable", error=message, winerror=code, diagnostic=str(exc))
    finally:
        partial.unlink(missing_ok=True)


def acquisition_issues(manifest):
    return [f"{r.get('source') or r.get('capability')}: {r.get('warning') or r.get('error', 'Unavailable')}"
            for r in manifest if r.get("warning") or r.get("status") != "acquired"]


def capture_metadata(case, root, cancel):
    entries = []
    for base in (Path.home() / "Desktop", Path.home() / "Documents", Path.home() / "Downloads"):
        for directory, dirs, files in os.walk(base, followlinks=False):
            here = Path(directory)
            dirs[:] = [d for d in dirs if d not in (".venv", ".git", "node_modules")
                       and (here / d).resolve() != case.folder.resolve() and not (here / d).is_junction()]
            for name in files:
                if cancel():
                    raise Cancelled()
                path = here / name
                try:
                    st = path.stat()
                except OSError:
                    continue
                entries.append(dict(type="File modified", path=str(path), detail=str(path), size=st.st_size,
                                    timestamp=datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat()))
                if len(entries) == 5000:
                    break
            if len(entries) == 5000:
                break
        if len(entries) == 5000:
            break
    dest = root / "file_metadata.json"
    dest.write_text(json.dumps(entries), encoding="utf-8")
    return dict(path=dest.name, source="Desktop, Documents, Downloads (up to 5,000 files)",
                status="acquired", sha256=hash_file(dest), records=len(entries))


def acquire(case, capability, progress, cancel, selected=None):
    if os.name != "nt":
        raise OSError("Live acquisition requires Windows.")
    session = case.folder / "acquisitions" / uuid4().hex
    root = session / "evidence"
    root.mkdir(parents=True)
    manifest = []
    scopes = CAPABILITIES if capability == "All supported sources" else (capability,)
    seen = set()
    try:
        for scope in scopes:
            if scope in SNAPSHOTS or scope in (RAM_CAPTURE, RAM_IMPORT):
                try:
                    manifest.append(collect(scope, root, progress, cancel, selected))
                except Cancelled:
                    manifest.append(dict(capability=scope, status="cancelled"))
                    raise
                except (OSError, ValueError) as exc:
                    manifest.append(dict(capability=scope, status="failed", error=str(exc)))
                    if len(scopes) == 1:
                        raise
                continue
            if scope == "File metadata":
                manifest.append(capture_metadata(case, root, cancel))
                continue
            if scope == "Registry" or (scope == "USB history" and "Registry" not in scopes):
                try:
                    manifest.append(capture_registry(root, scope == "USB history", progress, cancel))
                except Cancelled:
                    manifest.append(dict(capability=scope, status="cancelled"))
                    raise
                except OSError as exc:
                    manifest.append(dict(capability=scope, status="failed", error=str(exc)))
            for src, relative in candidates(scope):
                if src in seen:
                    continue
                seen.add(src)
                if cancel():
                    raise Cancelled()
                record = dict(source=str(src), path=relative.as_posix(), capability=scope)
                manifest.append(record)
                dest = root / relative
                dest.parent.mkdir(parents=True, exist_ok=True)
                progress(f"Collecting {src.name}…")
                if scope in CHANNELS:
                    _export_channel(src, dest, scope, record, progress, cancel)
                    continue
                partial = dest.with_suffix(dest.suffix + ".partial")
                try:
                    digest = hashlib.sha256()
                    with src.open("rb") as source, partial.open("xb") as out:
                        while block := source.read(1024 * 1024):
                            if cancel():
                                raise Cancelled()
                            out.write(block)
                            digest.update(block)
                    partial.rename(dest)
                    record.update(status="acquired", sha256=digest.hexdigest())
                except OSError as exc:
                    record.update(status="unavailable", error=str(exc))
                finally:
                    partial.unlink(missing_ok=True)
    finally:
        try:
            case.log("Acquisition session", f"{capability} / {session} / {sum(r.get('status')=='acquired' for r in manifest)} acquired")
            cp = snapshot(case)
            for record in manifest:
                record["custody_checkpoint"] = cp
        finally:
            (session / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    if not any(r.get("status") == "acquired" for r in manifest):
        reasons = "\n".join(acquisition_issues(manifest)) or "No matching sources were found."
        raise OSError(f"{capability} could not be collected.\n\n{reasons}\n\nManifest: {session / 'manifest.json'}")
    sid = case.add_source("folder", f"Acquisition · {capability}", str(root))
    ingest_source(case, sid, False, progress, cancel)
    for record in manifest:
        if record["status"] == "acquired":
            case.conn().execute("UPDATE files SET sha256=? WHERE source_id=? AND path=?",
                                (record["sha256"], sid, "/" + record["path"]))
    case.conn().commit()
    companion(case, session / "manifest.json")
    return sid


def verify_evidence(case, progress, cancel):
    reader = EvidenceReader()
    matched, errors = 0, []
    for s in case.list_sources():
        if cancel():
            raise Cancelled()
        if s["sha256"]:
            progress(f"Verifying {s['name']}…")
            try:
                if hash_file(s["path"], progress, cancel) == s["sha256"]:
                    matched += 1
                else:
                    errors.append(f"{s['name']} · SHA-256 mismatch")
            except OSError as exc:
                errors.append(f"{s['name']} · {exc}")
        for f in case.rows("SELECT * FROM files WHERE source_id=? AND sha256 IS NOT NULL", (s["id"],)):
            try:
                digest = hashlib.sha256()
                if s["kind"] in ("folder", "file"):
                    path = reader.local_path(s, f)
                    value = hash_file(path, cancel=cancel)
                else:
                    for chunk in reader.iter_chunks(s, f):
                        if cancel():
                            raise Cancelled()
                        digest.update(chunk)
                    value = digest.hexdigest()
                if value == f["sha256"]:
                    matched += 1
                else:
                    errors.append(f"{s['name']} {f['path']} · SHA-256 mismatch")
            except (OSError, ValueError, RuntimeError) as exc:
                errors.append(f"{f['path']} · {exc}")
    summary = f"{matched} recorded hashes matched. {len(errors)} failed."
    if not matched and not errors:
        summary = "No recorded SHA-256 baselines. Hash a source or file first."
    case.log("Evidence integrity checked", summary + "\n" + "\n".join(errors))
    return summary + ("\n" + "\n".join(errors[:20]) if errors else "")
