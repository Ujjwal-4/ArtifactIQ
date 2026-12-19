"""Reproducible synthetic disk test. Run with python -m artifactiq.validation."""
import hashlib
import json
import struct
import tempfile
from collections import Counter
from datetime import datetime
from pathlib import Path

from .core.case import Case
from .forensics.fsimage import EvidenceReader
from .forensics.ingest import ingest_source
from .forensics.modules import run_modules
from .forensics.investigation import analyze_case

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
INPUTS = [
    ("execution_checks.json", "EXEC", "abb2d96c63887bccd66fedc8e3f129822b70ed6c5f45b1d62e8d1601295b1da9"),
    ("remote_sessions.json", "REMOTE", "640d7539931a01eaf7552eddc1b4ec444d868d12300c3b43b0937c02d21c67f5"),
]


def reference_image():
    # Fixed 8 MiB FAT16 volume, one sector per cluster, two 64-sector FATs.
    disk = bytearray(16384 * 512)
    disk[:11] = b"\xeb\x3c\x90ARTIQ   "
    struct.pack_into("<HBHBHHBHHHII", disk, 11, 512, 1, 1, 2, 512, 16384, 248, 64, 32, 64, 0, 0)
    struct.pack_into("<BBBI11s8s", disk, 36, 128, 0, 41, 42, b"ARTIFACTIQ ", b"FAT16   ")
    disk[510:512] = b"\x55\xaa"
    fat = bytearray(64 * 512)
    struct.pack_into("<HH", fat, 0, 0xfff8, 0xffff)
    cluster = 2
    expected = Counter()
    for i, (name, stem, digest) in enumerate(INPUTS):
        raw = (EXAMPLES / name).read_bytes().replace(b"\r\n", b"\n")
        if hashlib.sha256(raw).hexdigest() != digest:
            raise ValueError(f"Reference input changed: {name}")
        # A VFAT long name keeps the four-character JSON extension intact.
        filename = stem + ".json"
        alias = (stem.ljust(8) + "JSO").encode()
        checksum = 0
        for value in alias:
            checksum = (((checksum & 1) << 7) + (checksum >> 1) + value) & 255
        entry = 129 * 512 + 64 * i
        chars = (filename + "\0").ljust(13, "\uffff").encode("utf-16le")
        struct.pack_into("<B10sBBB12sH4s", disk, entry, 65, chars[:10], 15, 0, checksum, chars[10:22], 0, chars[22:])
        struct.pack_into("<11sB14xHI", disk, entry + 32, alias, 32, cluster, len(raw))
        offset = (161 + cluster - 2) * 512
        disk[offset:offset + len(raw)] = raw
        end = cluster + (len(raw) + 511) // 512
        for j in range(cluster, end):
            struct.pack_into("<H", fat, j * 2, j + 1 if j + 1 < end else 65535)
        cluster = end
        for row in json.loads(raw):
            expected[identity(filename, int(datetime.fromisoformat(row["timestamp"]).timestamp()), row)] += 1
    disk[512:129 * 512] = fat * 2
    return disk, expected


def identity(name, ts, data):
    return (name.lower(), ts, data.get("host"), data.get("type"),
            str(data.get("event_id", "")), data.get("session_id"))


def validate(progress=lambda _: None, cancel=lambda: False):
    disk, expected = reference_image()
    digest = hashlib.sha256(disk).hexdigest()
    with tempfile.TemporaryDirectory() as folder:
        image = Path(folder) / "reference.img"
        image.write_bytes(disk)
        case = Case.create(folder, "Reference", "Test")
        try:
            sid = case.add_source("image", image.name, str(image), len(disk))
            ingest_source(case, sid, True, progress, cancel)
            run_modules(case, EvidenceReader(), sid, progress, cancel)
            actual = Counter(identity(r["name"], r["ts"], json.loads(r["details"]))
                             for r in case.rows("SELECT f.name,a.ts,a.details FROM artifacts a "
                                                "JOIN files f ON f.id=a.file_id"))
            result = analyze_case(case)
            groups = result["predictions"]
            checks = {
                "Image SHA-256 matched": digest == case.get_source(sid)["sha256"] == hashlib.sha256(image.read_bytes()).hexdigest(),
                "Internal custody links": case.verify_custody()[0],
                "Five execution follow-ups": [g["matched"] for g in groups if g["rule"] == "execution"] == [5],
                "Three RDP follow-ups": [g["matched"] for g in groups if g["category"] == "RDP"] == [3],
                "SSH file transfer and command in session": any(
                    link.get("sid") == "lab-7" and sum(bool(c.get("match_id")) for c in link["checks"]) == 3
                    for g in groups for link in g["links"]),
                "SSH post-logout privilege excluded": not any(
                    c.get("match_id") == e["artifact_id"] for e in result["timeline"]
                    if e["type"] == "SSH privilege granted" for g in groups
                    for link in g["links"] for c in link.get("checks", [])),
            }
            return dict(passed=expected == actual and all(checks.values()), image_sha256=digest,
                        expected=expected.total(), matched=(expected & actual).total(),
                        missing=list((expected - actual).elements()), unexpected=list((actual - expected).elements()),
                        checks=checks)
        finally:
            case.close_connection()


if __name__ == "__main__":
    report = validate()
    print(json.dumps(report, indent=2))
    raise SystemExit(0 if report["passed"] else 1)

