"""Read selected local registry keys with the current Windows token."""
import json
from datetime import datetime, timedelta, timezone

from .fsimage import Cancelled
from .ingest import hash_file

USB = r"SYSTEM\CurrentControlSet\Enum\USBSTOR"
VERSION = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
SOFTWARE = (r"SOFTWARE\Microsoft\Windows\CurrentVersion",
            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion")
FILETIME_BASE = datetime(1601, 1, 1, tzinfo=timezone.utc)


def _text(key, name):
    import winreg
    try:
        value, _ = winreg.QueryValueEx(key, name)
        return value if isinstance(value, str) else ""
    except FileNotFoundError:
        return ""


def read_registry(usb_only, cancel):
    import winreg
    events, errors, missing = [], [], []
    opened = 0

    def read(path, kind, device_class=None):
        nonlocal opened
        if cancel():
            raise Cancelled()
        try:
            handle = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ)
        except FileNotFoundError:
            missing.append(path)
            return
        except OSError as exc:
            errors.append(f"HKLM\\{path}: {exc}")
            return
        with handle as key:
            opened += 1
            try:
                children, values, ticks = winreg.QueryInfoKey(key)
                stamp = (FILETIME_BASE + timedelta(microseconds=ticks // 10)).isoformat() if ticks else None
                def add(category, event, detail, **fields):
                    events.append(dict(category=category, type=event, detail=detail, key="HKLM\\" + path,
                                       timestamp=stamp, time_basis="Registry key last write (UTC)", **fields))
                if kind == "version":
                    build = _text(key, "CurrentBuildNumber")
                    if build:
                        add("Registry", "Windows build", "Windows build " + build, build=build)
                elif kind == "startup":
                    for i in range(values):
                        if cancel():
                            raise Cancelled()
                        name, command, _ = winreg.EnumValue(key, i)
                        if isinstance(command, str):
                            add("Persistence", "Run key entry", f"Autorun: {name} = {command}",
                                name=name, command=command)
                elif kind == "program":
                    name = _text(key, "DisplayName")
                    if name:
                        add("Installed Programs", "Installed program", "Installed: " + name, name=name,
                            version=_text(key, "DisplayVersion"))
                elif kind == "device":
                    name = _text(key, "FriendlyName") or device_class
                    add("USB Devices", "USB storage device", "USB device: " + name,
                        friendly_name=name, serial=path.rsplit("\\", 1)[-1], device_class=device_class)
                else:
                    child_kind = {"programs": "program", "usb": "class", "class": "device"}[kind]
                    for i in range(children):
                        child = winreg.EnumKey(key, i)
                        read(path + "\\" + child, child_kind, child if kind == "usb" else device_class)
            except (OSError, OverflowError) as exc:
                errors.append(f"HKLM\\{path}: {exc}")

    if not usb_only:
        read(VERSION, "version")
        for base in SOFTWARE:
            for sub in ("Run", "RunOnce"):
                read(base + "\\" + sub, "startup")
            read(base + "\\Uninstall", "programs")
    read(USB, "usb")
    return events, opened, missing, errors


def capture_registry(root, usb_only, progress, cancel):
    scope = "USB history" if usb_only else "Registry"
    progress("Reading USB storage history…" if usb_only else "Reading selected Windows Registry keys…")
    record = dict(capability=scope, source="HKLM USBSTOR" if usb_only else "HKLM SOFTWARE and USBSTOR",
                  method="winreg (selected keys, read-only)", started=datetime.now(timezone.utc).isoformat())
    events, opened, missing, errors = read_registry(usb_only, cancel)
    record.update(records=len(events), keys_opened=opened, missing_keys=missing,
                  errors=errors, finished=datetime.now(timezone.utc).isoformat())
    if not events:
        record.update(status="unavailable" if errors else "empty",
                      error=errors[0] if errors else "No matching registry records were found.")
        return record
    dest = root / "Registry" / "registry_snapshot.json"
    partial = dest.with_suffix(".partial")
    dest.parent.mkdir(exist_ok=True)
    try:
        if cancel():
            raise Cancelled()
        partial.write_text(json.dumps({"format": "ArtifactIQ.Registry.1", "events": events}),
                           encoding="utf-8")
        digest = hash_file(partial, cancel=cancel)
        partial.rename(dest)
        record.update(status="acquired", path=dest.relative_to(root).as_posix(), sha256=digest)
        if errors:
            record["warning"] = f"{len(errors)} registry read errors. See manifest for details."
    finally:
        partial.unlink(missing_ok=True)
    return record
