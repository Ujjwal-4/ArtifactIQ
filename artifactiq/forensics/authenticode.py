"""On-demand Authenticode verification of indexed executable bytes."""
import hashlib
import json
import os
from pathlib import Path
import tempfile

from .fsimage import Cancelled
from .volatile import run_command

SUPPORTED = {"exe", "dll", "sys", "ocx", "scr", "msi"}
LIMIT = 512 * 1024 * 1024
_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$s = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $env:ARTIFACTIQ_VERIFY_FILE
[pscustomobject]@{
    Status = $s.Status.ToString()
    Publisher = $s.SignerCertificate.Subject
    Issuer = $s.SignerCertificate.Issuer
    Thumbprint = $s.SignerCertificate.Thumbprint
    Type = $s.SignatureType.ToString()
} | ConvertTo-Json -Compress
"""


def verify_signature(reader, source, file, progress, cancel):
    ext = (file["ext"] or "").lower()
    if os.name != "nt" or ext not in SUPPORTED:
        raise ValueError("Select a supported Windows executable file.")
    if not 0 < (file["size"] or 0) <= LIMIT:
        raise ValueError("Signature verification requires a nonempty file up to 512 MiB.")
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    with tempfile.TemporaryDirectory(prefix="ArtifactIQ-signature-") as folder:
        target = Path(folder) / ("sample." + ext)
        digest = hashlib.sha256()
        progress("Reading and hashing the selected evidence file…")
        with target.open("xb") as stream:
            for chunk in reader.iter_chunks(source, file):
                if cancel():
                    raise Cancelled()
                if stream.tell() + len(chunk) > file["size"]:
                    raise ValueError("Evidence exceeds its indexed size.")
                stream.write(chunk)
                digest.update(chunk)
            if stream.tell() != file["size"]:
                raise ValueError("Incomplete evidence file.")
        sha = digest.hexdigest()
        for baseline in (file["sha256"], source["sha256"] if source["kind"] == "file" else None):
            if baseline and baseline.lower() != sha:
                raise ValueError("Evidence SHA-256 differs from the recorded baseline.")
        progress("Checking Windows Authenticode trust…")
        raw = run_command([str(powershell), "-NoProfile", "-NonInteractive", "-Command", _SCRIPT],
                          cancel, timeout=45, cwd=str(powershell.parent),
                          env={**{k:v for k,v in os.environ.items() if k.upper() != "PSMODULEPATH"},
                               "PSModulePath": str(powershell.parent / "Modules"), "ARTIFACTIQ_VERIFY_FILE": str(target)})
        data = json.loads(raw.decode("utf-8-sig"))
        with target.open("rb") as verified:
            if hashlib.file_digest(verified, "sha256").hexdigest() != sha:
                raise ValueError("Temporary copy changed during verification.")
        return {**data, "SHA-256": sha}
