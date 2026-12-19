"""Build the offline Windows installer with the project's 64-bit Python environment."""
import argparse
import os
import re
from importlib.metadata import distributions
import struct
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = Path(sys.base_prefix)
SITE = Path(sys.prefix) / "Lib/site-packages"
CSC = Path(os.environ["SystemRoot"]) / "Microsoft.NET/Framework64/v4.0.30319/csc.exe"
DIST = ROOT / "dist"


def compile_exe(source, target, *options):
    subprocess.run([str(CSC), "/nologo", "/target:winexe", "/platform:x64", "/optimize+",
                    "/r:System.Windows.Forms.dll", "/out:" + str(target),
                    "/win32icon:" + str(ROOT / "artifactiq/assets/artifactiq.ico"), *options,
                    str(ROOT / "packaging" / source)], check=True)


def bundle(z, src, dest):
    files = sorted(src.rglob("*")) if src.is_dir() else [src]
    for file in files:
        if file.is_file() and "__pycache__" not in file.parts and file.suffix != ".pyc":
            z.write(file, Path(dest) / file.relative_to(src) if src.is_dir() else dest)


def check_reportlab(site):
    versions = [d.version for d in distributions(path=[str(site)])
                if d.metadata["Name"].lower() == "reportlab"]
    if len(versions) != 1 or not re.fullmatch(r"4\.(?:[4-9]|[1-9]\d+)(?:\.\d+)?", versions[0]):
        raise SystemExit(f"Expected one ReportLab >=4.4,<5 in {site}, found {versions}. "
                         "Install requirements.txt in a fresh build environment.")
    import reportlab
    if (Path(reportlab.__file__).resolve().parent != (site / "reportlab").resolve()
            or reportlab.Version != versions[0]):
        raise SystemExit("ReportLab runtime and package metadata disagree.")
    print(f"Bundling ReportLab {versions[0]}", flush=True)


def sign(path, args):
    if not args.certificate:
        print(f"Unsigned development build of {path.name}", flush=True)
        return
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    command = [str(powershell), "-NoProfile", "-NonInteractive", "-File",
               str(ROOT / "packaging/sign_windows.ps1"), "-FilePath", str(path),
               "-Thumbprint", args.certificate]
    if args.test_certificate:
        command.append("-TestCertificate")
    import lief
    subprocess.run(command, check=True)
    binary = lief.PE.parse(str(path))
    if binary is None or binary.verify_signature() != lief.PE.Signature.VERIFICATION_FLAGS.OK:
        raise SystemExit(f"Authenticode signature verification failed for {path.name}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--certificate", help="Windows code-signing certificate thumbprint")
    parser.add_argument("--test-certificate", action="store_true",
                        help="Allow a self-signed development certificate only")
    parser.add_argument("--output-dir", type=Path, default=DIST)
    args = parser.parse_args()
    if args.test_certificate and not args.certificate:
        parser.error("--test-certificate requires --certificate")
    if args.certificate and not re.fullmatch("[a-fA-F0-9]{40}", args.certificate):
        parser.error("Invalid certificate thumbprint")
    if struct.calcsize("P") != 8 or not SITE.is_dir():
        raise SystemExit("Build with the project's 64-bit Windows virtual environment.")
    check_reportlab(SITE)
    output = args.output_dir.resolve()
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output) as tmp:
        work = Path(tmp)
        compile_exe("Launcher.cs", work / "ArtifactIQ.exe")
        sign(work / "ArtifactIQ.exe", args)
        archive = work / "app.zip"
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=5) as z:
            for name in ("ArtifactIQ.exe",):
                bundle(z, work / name, name)
            for name in ("artifactiq", "main.py", "README.md", "examples/process_summary.py", "examples/remote_sessions.json", "examples/execution_checks.json", "examples/rules", "examples/imports"):
                bundle(z, ROOT / name, name)
            dll = f"python{sys.version_info.major}{sys.version_info.minor}"
            for name in ("pythonw.exe", "python.exe", dll + ".dll", "python3.dll", "vcruntime140.dll",
                         "vcruntime140_1.dll", "LICENSE.txt"):
                bundle(z, BASE / name, name)
            z.writestr(dll + "._pth", ".\nLib\nDLLs\nLib/site-packages\n")
            for path in (BASE / "Lib").iterdir():
                if path.stem in sys.stdlib_module_names and (path.is_dir() or path.suffix == ".py"):
                    bundle(z, path, "Lib/" + path.name)
            for path in (BASE / "DLLs").iterdir():
                if path.suffix in {".pyd", ".dll"}:
                    bundle(z, path, "DLLs/" + path.name)
            deps = ["yaml", "defusedxml", "Evtx", "Registry", "unicodecsv", "hexdump.py", "reportlab", "PIL", "charset_normalizer"]
            deps.extend(p.name for p in SITE.glob("pytsk3*.pyd"))
            yara_files = list(SITE.glob("yara*.pyd"))
            if not yara_files or not (SITE / "yaml").is_dir():
                raise SystemExit("Install PyYAML and yara-python before packaging.")
            deps.extend(p.name for p in yara_files)
            deps.extend(["volatility3", "pefile.py", "peutils.py", "ordlookup"])
            for folder in ("PySide6", "shiboken6"):
                libs = SITE / folder
                patterns = ["*.py", "msv*.dll", "vcruntime*.dll", "concrt*.dll"]
                if folder == "shiboken6":
                    patterns += ["Shiboken.pyd", "shiboken6.abi3.dll"]
                else:
                    patterns += ["pyside6.abi3.dll", "support", "plugins/platforms", "plugins/styles"]
                    for module in ("Core", "Gui", "Widgets", "PrintSupport", "Network"):
                        patterns += ["Qt6" + module + ".dll", "Qt" + module + ".pyd"]
                for pattern in patterns:
                    deps.extend(str(p.relative_to(SITE)) for p in libs.glob(pattern))
            for p in SITE.glob("*.dist-info"):
                if not p.name.lower().startswith(("pip-", "lief-")):
                    deps.extend(str(f.relative_to(SITE)) for f in p.iterdir()
                                if "licen" in f.name.lower() or f.name == "METADATA")
            for name in sorted(set(deps)):
                bundle(z, SITE / name, Path("Lib/site-packages") / name)
        installer = work / "ArtifactIQ-Setup.exe"
        compile_exe("Setup.cs", installer, "/r:Microsoft.CSharp.dll",
                    "/r:System.IO.Compression.dll", "/r:System.IO.Compression.FileSystem.dll",
                    "/resource:" + str(archive) + ",app.zip")
        sign(installer, args)
        installer.replace(output / installer.name)
        print(output / installer.name)


if __name__ == "__main__":
    main()
