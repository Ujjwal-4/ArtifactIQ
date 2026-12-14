"""Windows volatile evidence collectors. Snapshot timestamps record observation time."""
import json
import os
import socket
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

from .fsimage import Cancelled
from .ingest import hash_file

SNAPSHOTS = {
    "Running processes": ("Get-Process | Select-Object Id,ProcessName,WorkingSet64,HandleCount,"
                          "@{n='StartTimeUtc';e={try {$_.StartTime.ToUniversalTime().ToString('o')} catch {$null}}}", "ProcessName"),
    "RAM usage": ("Get-CimInstance Win32_OperatingSystem | Select-Object CSName,TotalVisibleMemorySize,FreePhysicalMemory", "CSName"),
    "Services": ("Get-Service | Select-Object Name,DisplayName,@{n='State';e={$_.Status.ToString()}}", "DisplayName"),
    "TCP connections": ("Get-NetTCPConnection | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,OwningProcess,@{n='State';e={$_.State.ToString()}}", "LocalAddress"),
}
RAM_CAPTURE = "Physical RAM image (WinPmem Mini)"
RAM_IMPORT = "Import existing RAM image"


def run_command(args, cancel, timeout=None):
    start = time.monotonic()
    with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          creationflags=subprocess.CREATE_NO_WINDOW) as proc:
        try:
            while True:
                if cancel():
                    raise Cancelled()
                if timeout and time.monotonic() - start > timeout:
                    raise OSError("Collector timed out.")
                try:
                    output, errors = proc.communicate(timeout=0.3)
                    break
                except subprocess.TimeoutExpired:
                    continue
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
    if proc.returncode:
        reason = (errors or output)[-1500:].decode("utf-8", "replace").strip()
        raise OSError(f"Collector exited with code {proc.returncode}. {reason}")
    return output


def collect(scope, root, progress, cancel, selected=None):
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
                run_command([source, str(partial.resolve())], cancel)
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
                completed_utc=datetime.now(timezone.utc).isoformat())
