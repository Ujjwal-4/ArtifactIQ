"""Opt-in extensions for the external Volatility CLI."""
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
import tempfile

from .volatile import run_command


def cli_env():
    env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONNOUSERSITE="1")
    env.pop("PYTHONPATH", None)
    return env


def validate_tool(tool):
    exe = Path(tool)
    if not exe.is_absolute() or not exe.is_file() or exe.suffix.lower() != ".exe":
        raise ValueError("Choose the trusted Volatility 3 executable (vol.exe).")
    return exe


def source_bytes(path):
    source = Path(path)
    if not source.is_absolute() or source.suffix.lower() != ".py" or not source.is_file():
        raise ValueError("Select an existing standalone Python plugin.")
    if source.stat().st_size > 8 * 1024 * 1024:
        raise ValueError("Standalone plugin exceeds 8 MiB.")
    return source.read_bytes()


@dataclass(frozen=True)
class Extension:
    name: str
    path: str = ""
    digest: str = ""

    def __post_init__(self):
        if not all(isinstance(x, str) for x in (self.name, self.path, self.digest)):
            raise ValueError("Invalid plugin settings.")
        if not re.fullmatch(r"[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)+", self.name, re.ASCII):
            raise ValueError("Invalid Volatility plugin identifier.")
        if self.path:
            if not re.fullmatch("[a-f0-9]{64}", self.digest) or not self.name.startswith(module(self.digest) + "."):
                raise ValueError("Invalid local plugin identity.")
        elif self.digest or not self.name.startswith("windows."):
            raise ValueError("Select an installed Windows plugin.")

    def read(self):
        if not self.path:
            return None
        data = source_bytes(self.path)
        if hashlib.sha256(data).hexdigest() != self.digest:
            raise ValueError("Plugin file changed. Review it and add the new version before running it.")
        return data


def module(digest):
    return "aiq_" + digest[:12]


def stage(work, data, digest):
    # Only the approved bytes enter the plugin search path, never sibling files.
    folder = Path(work) / "extensions"
    folder.mkdir()
    (folder / (module(digest) + ".py")).write_bytes(data)
    return ["-p", str(folder)]


def discover(tool, path, digest, cancel):
    exe = validate_tool(tool)
    with tempfile.TemporaryDirectory() as work:
        args = [str(exe), "--offline", "--cache-path", work]
        prefix = "windows."
        if path:
            prefix = module(digest) + "."
            data = Extension(prefix + "Probe", path, digest).read()
            args.extend(stage(work, data, digest))
        output = run_command([*args, "--help"], cancel, timeout=120, cwd=work, env=cli_env())
    names = re.findall(r"(?m)^[ \t]+([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+)(?=\s|$)",
                       output.decode("utf-8", "replace"), re.ASCII)
    plugins = [Extension(name, path, digest) for name in sorted(set(names)) if name.startswith(prefix)]
    if not plugins:
        raise ValueError("No compatible plugins found. Check the selected Volatility 3 launcher, "
                         "plugin dependencies and standalone PluginInterface class.")
    return plugins
