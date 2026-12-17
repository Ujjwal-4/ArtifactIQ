"""Offline Volatility 3 workflow for hashed Windows memory images."""
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
import re
from pathlib import Path
import tempfile

from .fsimage import Cancelled, EvidenceReader
from .ingest import hash_file
from .volatile import run_command
from .vol_plugins import Extension, cli_env, stage, validate_tool

PLUGINS = {
    "Windows information": "windows.info.Info",
    "Running processes": "windows.pslist.PsList",
    "Process tree": "windows.pstree.PsTree",
    "Process scan": "windows.psscan.PsScan",
    "Network endpoints": "windows.netscan.NetScan",
}


def images(case):
    return case.rows("""SELECT f.id, f.source_id, f.name, f.size, f.path, s.name AS source,
                        coalesce(f.sha256,s.sha256) AS digest
                        FROM files f JOIN sources s ON s.id=f.source_id
                        WHERE s.status='ready' AND f.is_dir=0 AND f.deleted=0
                        AND ((s.kind='folder' AND f.name='physical-memory.raw' AND f.sha256 IS NOT NULL)
                          OR (s.kind='file' AND lower(f.ext) IN ('raw','mem','dmp','vmem')
                              AND coalesce(f.sha256,s.sha256) IS NOT NULL))
                        ORDER BY f.id DESC""")


def validate_rows(rows):
    pending = [rows]
    while pending:
        group = pending.pop()
        if not isinstance(group, list):
            raise ValueError("Expected a JSON array from Volatility 3.")
        for row in group:
            if not isinstance(row, dict):
                raise ValueError("Unexpected Volatility record format.")
            if "__children" in row:
                pending.append(row["__children"])


@contextmanager
def _protect_image(image):
    """Allow concurrent readers, denying writes and deletion throughout verification and analysis."""
    if os.name != "nt":
        yield False
        return
    import _winapi
    share_read = 0x00000001  # FILE_SHARE_READ
    try:
        handle = _winapi.CreateFile(str(image), _winapi.GENERIC_READ, share_read, 0,
                                    _winapi.OPEN_EXISTING, 0, 0)
    except OSError as exc:
        if exc.winerror == 32:
            raise OSError("RAM dump is open for writing or deletion. Close the other operation and retry.") from exc
        raise
    try:
        yield True
    finally:
        _winapi.CloseHandle(handle)


def _identity(image):
    stat = image.stat()
    return stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns


def _run_plugin(args, cancel, work, env):
    try:
        raw = run_command(args, cancel, timeout=1800, cwd=work, env=env)
    except OSError as exc:
        message = str(exc)
        if "OfflineException" in message and "symbol_table_name" in message:
            match = re.search(r"/symbols/([\w.-]+\.pdb)/([0-9a-f]{32})([0-9a-f]+)/", message, re.I)
            required = ""
            if match:
                pdb, guid, age = match.groups()
                required = f"\n\nRequired symbols: {pdb} · {guid} · age {int(age, 16)}"
            raise OSError(
                "Volatility could not find matching Windows symbols offline. "
                "Click Symbols… and select the folder containing the windows subfolder "
                "with the converted Volatility symbols. Retry Analyze offline with the same dump."
                + required
            ) from exc
        raise OSError("Volatility could not analyze this image. Check the Windows dump format "
                      "and matching local symbols.\n\n" + str(exc)) from exc
    rows = json.loads(raw.decode("utf-8-sig"))
    validate_rows(rows)
    return json.dumps(rows, ensure_ascii=False, allow_nan=False)


def run_memory(case, file_id, plugin, tool, symbols, progress, cancel):
    extension = plugin if isinstance(plugin, Extension) else None
    if extension and extension.name in PLUGINS.values():
        raise ValueError("Use the built-in entry for this plugin.")
    if not extension and plugin not in PLUGINS.values():
        raise ValueError("Choose a supported Windows plugin.")
    saved, _ = _analyze(case, file_id, [extension.name if extension else plugin], tool, symbols,
                        progress, cancel, extension)
    return saved[0]


def run_all_memory(case, file_id, tool, symbols, progress, cancel):
    return _analyze(case, file_id, list(PLUGINS.values()), tool, symbols, progress, cancel)


def _analyze(case, file_id, plugins, tool, symbols, progress, cancel, extension=None):
    pending = {}
    failures = {}
    item = next((f for f in images(case) if f["id"] == file_id), None)
    if not item:
        raise ValueError("Import a hashed memory image first.")
    image = EvidenceReader.local_path(case.get_source(item["source_id"]), item)
    exe = validate_tool(tool)
    if symbols and (not Path(symbols).is_dir() or ";" in symbols):
        raise ValueError("Choose one valid local symbols directory.")
    digest = item["digest"]
    context = f"file-{file_id} / {plugins} / image SHA-256 {digest}"
    try:
        data = extension.read() if extension else None
        if data is not None:
            context += f" / {extension.path} / plugin SHA-256 {extension.digest}"
        with _protect_image(image) as protected:
            before = _identity(image)
            context += " / SHA-256 + Windows read sharing only" if protected else " / SHA-256 before and after"
            progress("Verifying RAM dump before analysis…")
            if hash_file(image, progress, cancel) != digest:
                raise ValueError("The RAM dump no longer matches its SHA-256 baseline.")
            tool_hash = hash_file(exe, cancel=cancel)
            context += f" / {exe} / launcher SHA-256 {tool_hash}"
            args = [str(exe), "--offline", "-q", "-r", "json"]
            if symbols:
                args.extend(["-s", str(Path(symbols).resolve())])
            args.extend(["-f", str(image)])
            with tempfile.TemporaryDirectory() as work:
                # Build a fresh, writable index for an explicit symbol directory.
                # Without one, preserve access to Volatility's existing user cache.
                if symbols:
                    args[1:1] = ["--cache-path", work]
                if data is not None:
                    args[1:1] = stage(work, data, extension.digest)
                env = cli_env()
                for index, plugin in enumerate(plugins, 1):
                    if cancel():
                        raise Cancelled()
                    progress(f"Offline analysis {index}/{len(plugins)} - {plugin}")
                    try:
                        pending[plugin] = _run_plugin([*args, plugin], cancel, work, env)
                    except (OSError, ValueError) as exc:
                        if len(plugins) == 1:
                            raise
                        failures[plugin] = str(exc)
                    if _identity(image) != before:
                        raise ValueError("Image changed during analysis. Results discarded.")
            if not protected:
                progress("Rechecking RAM dump integrity...")
                if hash_file(image, progress, cancel) != digest:
                    raise ValueError("Image changed during analysis. Results discarded.")
            if _identity(image) != before:
                raise ValueError("Image changed during analysis. Results discarded.")
        if cancel():
            raise Cancelled()
        saved = []
        checksums = {}
        db = case.conn()
        with db:
            for plugin, data in pending.items():
                if cancel():
                    raise Cancelled()
                checksum = hashlib.sha256(data.encode()).hexdigest()
                now = datetime.now(timezone.utc).isoformat(timespec="seconds")
                run_id = db.execute("""INSERT INTO memory_runs
                    (file_id,image_sha256,plugin,created,result_sha256,result_json)
                    VALUES(?,?,?,?,?,?)""", (file_id, digest, plugin, now, checksum, data)).lastrowid
                saved.append(run_id)
                checksums[plugin] = checksum
        for plugin, run_id in zip(pending, saved):
            checksum = checksums[plugin]
            case.log("Memory analysis completed", f"run-{run_id} / {plugin} / {context} / results SHA-256 {checksum}")
        for plugin, error in failures.items():
            case.log("Memory analysis failed", f"{plugin} / {context} / {error[:300]}")
        return saved, failures
    except Cancelled:
        case.log("Memory analysis cancelled", context)
        raise
    except (ValueError, OSError) as exc:
        case.log("Memory analysis failed", f"{context} / {str(exc)[:300]}")
        raise


def load_result(case, run_id):
    row = case.conn().execute("SELECT * FROM memory_runs WHERE id=?", (run_id,)).fetchone()
    if not row or hashlib.sha256(row["result_json"].encode()).hexdigest() != row["result_sha256"]:
        raise ValueError("Missing or modified memory analysis result.")
    return row
