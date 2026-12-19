"""Analysis modules: pull forensic artifacts out of indexed evidence.

Each module reads files from the evidence (read-only), works on a temporary
copy, and emits artifacts. Extracted copies are hashed and the hashes saved.
"""
from __future__ import annotations

import csv
import hashlib
import json
import re
import sqlite3
import tempfile
import time
from defusedxml import ElementTree as ET
from defusedxml.common import DefusedXmlException
from contextlib import nullcontext
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .importers import adapt
from .event_reader import readers
from .fsimage import Cancelled
from .investigation import _parse_time
from ..core.case import CaseError
from .mitre import TECHNIQUES, tag

_NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


@dataclass(frozen=True)
class EventProgress:
    label: str
    done: int
    total: int
    elapsed: float

    @property
    def percent(self):
        return 100 * self.done // self.total if self.total else 100

    def text(self):
        left = self.total - self.done
        eta = "calculating…"
        if not left:
            eta = "complete"
        elif self.done and self.elapsed >= 0.5:
            seconds = max(1, round(self.elapsed * left / self.done))
            eta = f"~{seconds // 60}m {seconds % 60:02d}s"
        return (f"{self.label}\n{self.percent}% of file   ·   {self.done:,} / {self.total:,} events processed"
                f"   ·   {left:,} remaining\nFile ETA: {eta}")


# Bump when parser output or tagging rules change.
PARSER_VERSION = 1


def _signature(f, digest):
    version = [PARSER_VERSION, 2] if "sysmon" in f["name"].lower() else PARSER_VERSION
    if f["ext"].lower() in ("csv", "json", "jsonl"):
        version = [version, "external-1"]
    return json.dumps([version, f["path"], f["name"], f["ext"], digest])


class Ctx:
    def __init__(self, case, reader, source, workdir, cancel, progress, label, cached):
        self.case, self.reader, self.source, self.workdir, self.cancel = case, reader, source, workdir, cancel
        self.progress, self.label, self.cached = progress, label, cached
        self.out, self.notes = [], []
        self.reused, self.parsed = {}, {}
        workdir.mkdir(parents=True, exist_ok=True)

    def files(self, where, params=()):
        files = self.case.rows(
            f"SELECT * FROM files WHERE source_id=? AND is_dir=0 AND deleted=0 AND ({where}) ORDER BY id",
            (self.source["id"], *params))
        for index, f in enumerate(files, 1):
            if self.cancel():
                raise Cancelled()
            self.file_label = f"{self.label}\nFile {index}/{len(files)} · {f['name']}"
            self.progress(self.file_label + "\nVerifying evidence…")
            key = f["id"]
            self.digest = None
            entry = self.cached.get(key)
            if entry and f["sha256"] and entry[0] == _signature(f, f["sha256"]):
                self.extract(f, verify_only=True)
                self.reused[key] = entry
                self.progress(self.file_label + f"\nVerified unchanged · {entry[1]:,} artifacts reused")
                continue
            start, notes = len(self.out), len(self.notes)
            yield f
            if self.digest and len(self.notes) == notes:
                self.parsed[key] = (_signature(f, self.digest), len(self.out) - start)

    def extract(self, f, verify_only=False) -> Path:
        dest = self.workdir / f"{f['id']}_{re.sub(r'[^A-Za-z0-9._-]', '_', f['name'])}"
        md5, sha = hashlib.md5(usedforsecurity=False), hashlib.sha256()
        with (nullcontext() if verify_only else dest.open("wb")) as out:
            for chunk in self.reader.iter_chunks(self.source, f):
                if self.cancel():
                    raise Cancelled()
                if not verify_only:
                    out.write(chunk)
                    md5.update(chunk)
                sha.update(chunk)
        if self.source["kind"] == "file" and self.source["sha256"] and sha.hexdigest() != self.source["sha256"]:
            raise CaseError(f"SHA-256 mismatch for {f['path']} against the source baseline.")
        self.digest = sha.hexdigest()
        if verify_only:
            if self.digest != f["sha256"]:
                raise CaseError(f"SHA-256 mismatch for {f['path']}. The recorded baseline has been retained.")
        else:
            self.case.set_file_hashes(f["id"], md5.hexdigest(), self.digest)
            self.progress(self.file_label + "\nParsing…")
        return dest

    def add(self, f, module, category, type_, slug, ts, title, details):
        if self.cancel():
            raise Cancelled()
        t = tag(slug, details)
        tid, conf = t if t else (None, None)
        name, tactic = TECHNIQUES.get(tid, (None, None))
        self.out.append(dict(file_id=f["id"], module=module, category=category, type=type_, ts=int(ts or 0),
                             title=title, details=json.dumps(details, default=str), mitre_id=tid,
                             mitre_name=name, tactic=tactic, confidence=conf))


def _epoch(dt: datetime) -> int:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


# ---------------------------------------------------------------- Event logs
EVTX = {  # event id -> (slug, label)
    "4688": ("process_created", "Process created"), "4104": ("powershell", "PowerShell script block"),
    "4697": ("service_installed", "Service installed"), "5140": ("share", "Network share accessed"),
    "5156": ("connection", "Network connection permitted"), "4663": ("access", "Object accessed"),
    "4624": ("logon", "Logon"), "4625": ("failed_logon", "Failed logon"), "4634": ("logoff", "Logoff"),
    "4647": ("logoff", "Logoff"), "4648": ("explicit_logon", "Logon with explicit credentials"),
    "4672": ("priv_logon", "Privileged logon"), "4698": ("task_created", "Scheduled task created"),
    "4720": ("account_created", "User account created"), "4722": ("account_enabled", "User account enabled"),
    "4724": ("password_reset", "Password reset attempt"), "4732": ("group_add", "Member added to local group"),
    "1102": ("log_cleared", "Security audit log cleared"), "104": ("log_cleared", "Event log cleared"),
    "7045": ("service_installed", "Service installed"), "6005": ("boot", "Event log service started (boot)"),
    "6006": ("shutdown", "Event log service stopped (shutdown)"),
}


def _evtx_title(label, eid, d):
    who = d.get("TargetUserName") or d.get("SubjectUserName") or ""
    if eid in ("4624", "4625", "4648", "4634", "4647", "4672"):
        src = d.get("IpAddress") or d.get("WorkstationName") or ""
        extra = f" (type {d['LogonType']})" if d.get("LogonType") else ""
        return f"{label}: {who}{extra}" + (f" from {src}" if src not in ("", "-") else "")
    if eid == "7045":
        return f"{label}: {d.get('ServiceName', '')}  {d.get('ImagePath', '')}".strip()
    if eid == "4698":
        return f"{label}: {d.get('TaskName', '')}"
    if eid in ("4720", "4722", "4724", "4732"):
        return f"{label}: {who}"
    return label


def _evtx_record(xml: str):
    try:
        root = ET.fromstring(xml, forbid_dtd=True)
    except DefusedXmlException:
        return None
    except ET.ParseError:
        # EvtRender can emit literal control bytes in event data. Show them
        # as escaped values rather than silently dropping the whole event.
        escaped = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", lambda m: f"\\x{ord(m[0]):02x}", xml)
        if escaped == xml:
            return None
        try:
            root = ET.fromstring(escaped, forbid_dtd=True)
        except (ET.ParseError, DefusedXmlException):
            return None
    sysel = root.find("e:System", _NS)
    if sysel is None:
        return None
    eid = (sysel.findtext("e:EventID", default="", namespaces=_NS) or "").strip()
    tc = sysel.find("e:TimeCreated", _NS)
    prov = sysel.find("e:Provider", _NS)
    data = {}
    ed = root.find("e:EventData", _NS)
    if ed is not None:
        for i, el in enumerate(ed.findall("e:Data", _NS)):
            data[el.get("Name") or f"Data{i}"] = el.text or ""
    ud = root.find("e:UserData", _NS)  # 104 stores its data here
    if ud is not None:
        for el in ud.iter():
            if el.text and el.text.strip():
                data[el.tag.split('}')[-1]] = el.text.strip()
    return dict(eid=eid, ts=tc.get("SystemTime") if tc is not None else None,
                provider=prov.get("Name") if prov is not None else None,
                record_id=sysel.findtext("e:EventRecordID", default="", namespaces=_NS),
                channel=sysel.findtext("e:Channel", default="", namespaces=_NS),
                computer=sysel.findtext("e:Computer", default="", namespaces=_NS), data=data)


def evtx_module(ctx: Ctx):
    for f in ctx.files("lower(ext)='evtx'"):
        path = ctx.extract(f)
        start = len(ctx.out)
        errors = []
        for reader in readers():
            try:
                ctx.progress(ctx.file_label + "\nCounting events…")
                with reader(path, ctx.cancel) as (total, records):
                    _consume_events(ctx, f, total, records)
                break
            except Cancelled:
                raise
            except Exception as exc:
                # A fallback must never append duplicates to a partial result.
                del ctx.out[start:]
                errors.append(f"{reader.__name__}: {exc}")
                ctx.progress(ctx.file_label + "\nReader failed · checking alternatives…")
        else:
            ctx.notes.append(f"{f['name']}: " + " / ".join(errors))


def _consume_events(ctx, f, total, records):
    started = last = time.monotonic()
    done = skipped = 0
    ctx.progress(EventProgress(ctx.file_label, 0, total, 0))
    for xml in records:
        if ctx.cancel():
            raise Cancelled()
        r = _evtx_record(xml)
        if r and r["eid"]:
            _add_event(ctx, f, r)
        else:
            skipped += 1
        done += 1
        now = time.monotonic()
        if now - last >= 0.2 and done < total:
            ctx.progress(EventProgress(ctx.file_label, done, total, now - started))
            last = now
    if done != total:
        raise ValueError(f"Expected {total} records, read {done}")
    if skipped:
        ctx.notes.append(f"{f['name']}: skipped {skipped} malformed event(s)")
    ctx.progress(EventProgress(ctx.file_label, done, total, time.monotonic() - started))


def _add_event(ctx, f, r):
    slug, label = EVTX.get(r["eid"], ("", f"Event {r['eid']}"))
    if "sysmon" in (r["provider"] or "").lower():
        label = {"1": "process_created", "3": "network_connection",
                 "5": "Process terminated", "11": "file_created", "12": "Registry object changed",
                 "13": "Registry value set", "14": "Registry object renamed", "22": "DNS query"}.get(r["eid"], f"Sysmon event {r['eid']}")
        slug = ""
    _, ts = _parse_time(r["ts"])
    details = {**r["data"], "event_id": r["eid"], "log": f["name"], "provider": r["provider"],
               "record_id": r["record_id"], "channel": r["channel"],
               "original_time": r["ts"], "computer": r["computer"]}
    title = _evtx_title(label, r["eid"], r["data"])
    if "sysmon" in (r["provider"] or "").lower():
        title = " · ".join(str(x) for x in (label, details.get("Image"), details.get("QueryName"),
                          details.get("DestinationIp"), details.get("TargetFilename"), details.get("TargetObject")) if x)
    ctx.add(f, "Event logs", "Event Logs", label, slug, ts, title, details)


# ------------------------------------------------------------------ Registry
def registry_module(ctx: Ctx):
    from Registry import Registry
    for f in ctx.files("lower(name) IN ('system','software')"):
        hive = Registry.Registry(str(ctx.extract(f)))
        if f["name"].lower() == "system":
            usb = None
            for cs in ("ControlSet001", "ControlSet002", "CurrentControlSet"):
                try:
                    usb = hive.open(f"{cs}\\Enum\\USBSTOR")
                    break
                except Exception:
                    continue
            if usb is None:
                ctx.notes.append("SYSTEM hive: no USBSTOR key (no USB storage history)")
                continue
            for cls in usb.subkeys():
                for inst in cls.subkeys():
                    try:
                        friendly = inst.value("FriendlyName").value()
                    except Exception:
                        friendly = cls.name()
                    ctx.add(f, "Registry", "USB Devices", "USB storage device", "usb_connected", _epoch(inst.timestamp()),
                            f"USB device: {friendly}", {"device_class": cls.name(), "serial": inst.name(),
                                                        "friendly_name": friendly, "source": "SYSTEM\\USBSTOR (key last write)"})
        else:
            for sub in ("Microsoft\\Windows\\CurrentVersion\\Run", "Microsoft\\Windows\\CurrentVersion\\RunOnce"):
                try:
                    key = hive.open(sub)
                except Exception:
                    continue
                for v in key.values():
                    ctx.add(f, "Registry", "Persistence", "Run key entry", "run_key", _epoch(key.timestamp()),
                            f"Autorun: {v.name()} = {v.value()}", {"key": sub, "name": v.name(), "command": str(v.value())})
            try:
                uninstall = hive.open("Microsoft\\Windows\\CurrentVersion\\Uninstall")
            except Exception:
                continue
            for k in uninstall.subkeys():
                try:
                    name = k.value("DisplayName").value()
                except Exception:
                    continue
                ctx.add(f, "Registry", "Installed Programs", "Installed program", "program", _epoch(k.timestamp()),
                        f"Installed: {name}", {"name": name, "key": k.name()})


# --------------------------------------------------------------- Web history
def _chrome_ts(t):
    return int(t / 1_000_000 - 11644473600) if t else 0


def _cols(db, table):
    return {r[1] for r in db.execute(f"PRAGMA table_info({table})")}


def browser_module(ctx: Ctx):
    where = "lower(name) IN ('history', 'places.sqlite') OR lower(name) LIKE '%history.sqlite'"
    for f in ctx.files(where):
        path = ctx.extract(f)
        browser = "Firefox" if f["name"].lower() == "places.sqlite" else next(
            (b for b in ("Edge", "Brave", "Chrome") if b.lower() in f["path"].lower()), "Chromium")
        db = sqlite3.connect(f"{path.as_uri()}?mode=ro&immutable=1", uri=True)
        try:
            if browser == "Firefox":
                for url, title, vc, ts in db.execute("SELECT url,title,visit_count,last_visit_date FROM moz_places WHERE last_visit_date IS NOT NULL"):
                    ctx.add(f, "Web history", "Web Activity", "Visited page", "visit", (ts or 0) // 1_000_000,
                            f"Visited: {title or url}", {"url": url, "title": title, "visits": vc, "browser": browser})
                continue
            if {"url", "visit_time"} <= _cols(db, "visits"):
                visits = ("SELECT u.url,u.title,u.visit_count,v.visit_time FROM visits v "
                          "JOIN urls u ON u.id=v.url")
            else:
                visits = "SELECT url,title,visit_count,last_visit_time FROM urls"
            for url, title, vc, ts in db.execute(visits):
                ctx.add(f, "Web history", "Web Activity", "Visited page", "visit", _chrome_ts(ts),
                        f"Visited: {title or url}", {"url": url, "title": title, "visits": vc, "browser": browser})
            if "downloads" in {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}:
                have = _cols(db, "downloads")
                sel = ", ".join(c if c in have else f"NULL AS {c}" for c in
                                ("target_path", "start_time", "end_time", "total_bytes", "tab_url", "referrer"))
                for target, st, et, size, tab, ref in db.execute(f"SELECT {sel} FROM downloads"):
                    fname = (target or "").replace("\\", "/").rsplit("/", 1)[-1]
                    ctx.add(f, "Web history", "Web Activity", "File download", "download", _chrome_ts(et or st),
                            f"Downloaded: {fname}", {"file": fname, "saved_to": target, "bytes": size,
                                                     "from_page": tab, "referrer": ref, "browser": browser})
        except sqlite3.Error as exc:
            ctx.notes.append(f"{f['name']}: {exc}")
        finally:
            db.close()


# ----------------------------------------------------------------- USB log
_RE_DEV = re.compile(r">>>\s+\[Device Install.*? - (.+?)\]")
_RE_T = re.compile(r">>>\s+Section start (\d{4})/(\d\d)/(\d\d) (\d\d):(\d\d):(\d\d)")


def setupapi_module(ctx: Ctx):
    for f in ctx.files("lower(name)='setupapi.dev.log'"):
        with ctx.extract(f).open("r", errors="replace") as stream:
            _setupapi_records(ctx, f, stream)


def _setupapi_records(ctx, f, stream):
    dev = None
    for line in stream:
        m = _RE_DEV.search(line)
        if m:
            dev = m.group(1).strip()
            continue
        t = _RE_T.search(line)
        if t and dev:
            if dev.upper().startswith(("USBSTOR", "USB\\")):
                ctx.add(f, "USB install log", "USB Devices", "USB device first installed", "usb_connected", None,
                        f"USB device installed: {dev}",
                        {"device_id": dev, "source": "setupapi.dev.log", "local_time": t.group(0),
                         "time_note": "Local timestamp; source UTC offset unknown."})
            dev = None


def structured_events(ctx):
    for f in ctx.files("lower(ext) IN ('json','jsonl','csv')"):
        if f["size"] > 64 * 1024 * 1024:
            ctx.notes.append(f"{f['name']}: exceeds the 64 MiB structured import limit")
            continue
        try:
            with ctx.extract(f).open(encoding="utf-8-sig", newline="") as stream:
                if f["ext"].lower() == "csv":
                    records = csv.DictReader(stream)
                elif f["ext"].lower() == "jsonl":
                    records = (json.loads(line) for line in stream if line.strip())
                else:
                    records = json.load(stream)
                imported = 0
                registry = (f["name"] == "registry_snapshot.json" and isinstance(records, dict)
                            and records.get("format") == "ArtifactIQ.Registry.1")
                if isinstance(records, dict):
                    records = records.get("events", [records])
                for number, row in enumerate(records or [], 1):
                    if ctx.cancel():
                        raise Cancelled()
                    if not isinstance(row, dict):
                        continue
                    if not registry:
                        converted = adapt(row, number)
                        external = converted is not row
                        row = converted
                    else:
                        external = False
                    eid = str(row.get("event_id") or row.get("EventID") or row.get("EventId") or "")
                    if eid:
                        row["event_id"] = eid
                    slug, label = EVTX.get(eid, ("", eid))
                    if external and "sysmon" in str(row.get("provider")).lower():
                        slug = ""
                    kind = row.get("type") or row.get("event_type") or label
                    if not kind:
                        continue
                    stamp = row.get("timestamp") or row.get("ts_utc") or row.get("time") or row.get("TimeCreated")
                    _, epoch = _parse_time(stamp)
                    title = str(row.get("detail") or row.get("message") or row.get("description") or kind)
                    if registry:
                        slug = {"Run key entry": "run_key", "USB storage device": "usb_connected"}.get(kind, "")
                    module = "Registry" if registry else "Structured events"
                    if external:
                        module = row["import_tool"]
                        imported += 1
                    ctx.add(f, module, str(row.get("category") or "Imported Events"),
                            str(kind), slug, epoch, title, row)
                if imported:
                    ctx.case.log("External export parsed", f"source #{ctx.source['id']} / {f['path']} / {imported} records / SHA-256 {ctx.digest}")
        except (ValueError, TypeError, UnicodeError, csv.Error) as exc:
            ctx.notes.append(f"{f['name']}: {exc}")


def registry_export(ctx):
    for f in ctx.files("lower(ext)='reg'"):
        raw = ctx.extract(f).read_bytes()
        data = raw.decode("utf-16" if raw.startswith((b'\xff\xfe', b'\xfe\xff')) else "utf-8-sig", errors="replace")
        key = ""
        for line in data.splitlines():
            if ctx.cancel():
                raise Cancelled()
            line = line.strip()
            if line.startswith("[") and line.endswith("]"):
                key = line[1:-1]
            elif "=" in line and key:
                name, value = line.split("=", 1)
                details = dict(key=key, name=name.strip('"'), value=value.strip('"'))
                if key.lower().endswith(("\\currentversion\\run", "\\currentversion\\runonce")):
                    ctx.add(f, "Registry export", "Persistence", "Run key entry", "run_key", None,
                            f"Autorun: {name} = {value}", details)
                elif "\\usbstor\\" in key.lower():
                    details["device_id"] = key.split("\\")[-1]
                    ctx.add(f, "Registry export", "USB Devices", "USB registry value", "usb_connected",
                            None, f"USB registry: {value}", details)
                else:
                    ctx.add(f, "Registry export", "Registry", "Registry value", "", None, name, details)


MODULES = [("Structured events", structured_events), ("Registry exports", registry_export),
           ("Event logs (EVTX)", evtx_module), ("Registry hives", registry_module),
           ("Web history", browser_module), ("USB install log", setupapi_module)]


def run_modules(case, reader, source_id: int, progress=None, cancel=lambda: False, source_label=""):
    progress = progress or (lambda m: None)
    source = case.get_source(source_id)
    artifacts = []
    cached = case.cached_files(source_id)
    reused, parsed = {}, {}
    with tempfile.TemporaryDirectory(prefix="artifactiq-") as temp:
        workdir = Path(temp)
        for step, (name, fn) in enumerate(MODULES, 1):
            if cancel():
                raise Cancelled()
            label = f"{source_label}{source['name']}\nStep {step}/{len(MODULES)} · {name}"
            progress(label)
            ctx = Ctx(case, reader, source, workdir, cancel, progress, label, cached)
            try:
                fn(ctx)
            except (CaseError, Cancelled, OSError):
                raise
            except Exception as exc:
                ctx.notes.append(f"module error: {exc}")
            artifacts.extend(ctx.out)
            reused.update(ctx.reused)
            parsed.update(ctx.parsed)
            case.log("Analysis module run", f"{source['name']} / {name}: {len(ctx.out)} new artifacts, {len(ctx.reused)} files reused"
                     + (f"; notes: {'; '.join(ctx.notes)[:300]}" if ctx.notes else ""))
    if cancel():
        raise Cancelled()
    progress(f"{source_label}{source['name']}\nSaving results · {len(reused)} files reused")
    case.replace_artifacts(source_id, artifacts, reused, parsed)
    return len(artifacts) + sum(count for _, count in reused.values())
