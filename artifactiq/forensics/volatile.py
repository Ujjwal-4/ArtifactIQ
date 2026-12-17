"""Windows volatile evidence collectors. Snapshot timestamps record observation time."""
import json
import os
import re
import socket
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

from .fsimage import Cancelled
from .ingest import hash_file

SNAPSHOTS = {
    "Running processes": ("Get-Process | Select-Object Id,ProcessName,Path,WorkingSet64,HandleCount,"
                          "@{n='StartTimeUtc';e={try {$_.StartTime.ToUniversalTime().ToString('o')} catch {$null}}}", "ProcessName"),
    "RAM usage": ("Get-CimInstance Win32_OperatingSystem | Select-Object CSName,TotalVisibleMemorySize,FreePhysicalMemory", "CSName"),
    "Services": ("Get-Service | Select-Object Name,DisplayName,@{n='State';e={$_.Status.ToString()}}", "DisplayName"),
    "TCP connections": ("Get-NetTCPConnection | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,OwningProcess,@{n='State';e={$_.State.ToString()}}", "LocalAddress"),
}
RAM_CAPTURE = "Physical RAM image (WinPmem Mini)"
RAM_IMPORT = "Import existing RAM image"


def run_command(args, cancel, timeout=None, *, cwd=None, env=None, capture_status=False):
    start = time.monotonic()
    with subprocess.Popen(args, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          creationflags=subprocess.CREATE_NO_WINDOW) as proc:
        try:
            while True:
                if cancel():
                    raise Cancelled()
                if timeout and time.monotonic() - start > timeout:
                    raise OSError("External tool timed out.")
                try:
                    output, errors = proc.communicate(timeout=0.3)
                    break
                except subprocess.TimeoutExpired:
                    continue
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
    if capture_status:
        return proc.returncode, output + b"\n" + errors
    if proc.returncode:
        reason = (errors or output)[-1500:].decode("utf-8", "replace").strip()
        raise OSError(f"External tool exited with code {proc.returncode}. {reason}")
    return output


def _capture_memory(source, partial, cancel):
    code, raw = run_command([source, str(partial.resolve())], cancel, capture_status=True)
    if cancel():
        raise Cancelled()
    log = raw.decode("utf-8", "replace")
    size = partial.stat().st_size if partial.is_file() else 0
    # Mini returns the write_raw_image status directly. Its progress counter
    # describes block starts, so the last percentage can be below 100.
    ends = re.findall(r"(?im)^\s*-\s*end:\s*0x([0-9a-f]+)\s*$", log)
    expected = max((int(value, 16) for value in ends), default=None)
    failure = re.search(r"(?im)^.*\b(?:failed|fatal|error|access denied|disk full|no space left)\b.*$", log)
    if code not in (0, 1) or failure or not size:
        reason = failure.group().strip()[:250] if failure else (
            "No image was written." if not size else "Unexpected collector status.")
        raise OSError(f"WinPmem exited with code {code}. {reason}")
    if expected is not None and size != expected:
        raise OSError(f"WinPmem image size mismatch. Expected {expected:,} bytes, received {size:,}.")
    if code == 1 and not (expected and re.search(
            r"copy_memory.*?The system time is:.*?Driver Unloaded\.", log, re.I | re.S)):
        raise OSError("WinPmem returned code 1 without a verifiable final memory range and completion log.")
    details = dict(collector_exit_code=code, expected_size_bytes=expected)
    if re.search(r"(?im)^\s*\d+%\s+0x[0-9a-f]+\s+[.x]*x", log):
        details["warning"] = "WinPmem marked unreadable memory pages. Zero-filled areas may limit analysis."
    return details


def collect(scope, root, progress, cancel, selected=None):
    details = {}
    stamp = datetime.now(timezone.utc).isoformat()
    host = socket.gethostname()
    progress(f"Collecting {scope}…")
    if scope in SNAPSHOTS:
        command, label = SNAPSHOTS[scope]
        ps = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        script = ("$ErrorActionPreference='Stop'; [Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); "
                  f"ConvertTo-Json -Compress -InputObject @({command})")
        output = run_command([str(ps), "-NoProfile", "-NonInteractive", "-Command", script], cancel, 90)
        rows = json.loads(output.decode("utf-8-sig"))
        for row in rows:
            row.update(type=scope + " snapshot", category="Live snapshots", timestamp=stamp,
                       computer=host, detail=f"{scope} · {row[label]}")
            if scope == "Running processes":
                row["process_name"] = row["ProcessName"]
        dest = root / (scope.replace(" ", "_") + ".json")
        if not rows:
            rows.append(dict(type=scope + " snapshot", category="Live snapshots", timestamp=stamp,
                             computer=host, empty_snapshot=True, detail=f"{scope} · empty observation"))
        dest.write_text(json.dumps(rows, ensure_ascii=False), encoding="utf-8")
        source = command
    else:
        if not selected or not Path(selected).is_file():
            raise OSError("Choose an existing collector executable or RAM image.")
        source = str(Path(selected).resolve())
        dest = root / "physical-memory.raw"
        partial = root / "physical-memory.partial"
        try:
            if scope == RAM_CAPTURE:
                details = _capture_memory(source, partial, cancel)
                progress("Computing SHA-256 for the RAM dump…")
            else:
                with open(source, "rb") as inp, partial.open("xb") as out:
                    while block := inp.read(4 * 1024 * 1024):
                        if cancel():
                            raise Cancelled()
                        out.write(block)
            if not partial.stat().st_size:
                raise OSError("Memory image is empty.")
            if cancel():
                raise Cancelled()
            partial.rename(dest)
        finally:
            partial.unlink(missing_ok=True)
    try:
        digest = hash_file(dest, cancel=cancel)
    except BaseException:
        dest.unlink(missing_ok=True)
        raise
    return dict(source=source, path=dest.name, capability=scope, status="acquired", sha256=digest,
                size_bytes=dest.stat().st_size, collection_host=host, started_utc=stamp,
                completed_utc=datetime.now(timezone.utc).isoformat(), **details)
