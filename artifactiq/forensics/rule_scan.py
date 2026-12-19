"""Explicit, source-scoped rule scans, separate from triage scoring."""
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from .fsimage import Cancelled, EvidenceReader
from .sigma_rules import applies, compile_sigma

FILE_LIMIT = 64 * 1024 * 1024
MEMORY = {"mem", "raw", "dmp", "vmem"}
HIT_LIMIT = 5000


def memory_timeout(size):
    """Allow one minute per GiB for large rule sets, bounded to 3–30 minutes."""
    gib = 1024 ** 3
    return min(1800, max(180, 60 * ((size + gib - 1) // gib)))


def hit(report, **fields):
    report["matches"] += 1
    if len(report["hits"]) < HIT_LIMIT:
        report["hits"].append(fields)


def sigma(case, report, text, progress, cancel):
    rules = compile_sigma(text)
    report["rules"] = len(rules)
    rows = case.conn().execute(
        "SELECT a.id,a.details,a.title,a.module,a.ts,f.path,f.sha256 FROM artifacts a "
        "JOIN files f ON f.id=a.file_id WHERE a.source_id=? AND a.module IN "
        "('Event logs','Structured events','EvtxECmd','Plaso') ORDER BY a.id", (report["source_id"],))
    for row in rows:
        if cancel():
            raise Cancelled()
        report["examined"] += 1
        if report["examined"] % 500 == 1:
            progress(f"Sigma · record {report['examined']:,} · {row['path']}")
        fields = {k.lower(): v for k, v in json.loads(row["details"]).items()}
        for dest, src in (("eventid", "event_id"), ("computer", "host"),
                          ("image", "newprocessname"), ("parentimage", "parentprocessname")):
            if src in fields:
                fields.setdefault(dest, fields[src])
        if str(fields.get("eventid")) == "4688" and fields.get("newprocessname"):
            fields["image"] = fields["newprocessname"]
            fields.setdefault("parentimage", fields.get("parentprocessname") or fields.get("processname"))
        eligible = False
        for source, predicate, info in rules:
            if applies(source, fields):
                eligible = True
                if predicate(fields):
                    hit(report, **info, artifact=row["id"], path=row["path"], detail=row["title"][:500],
                        sha256=row["sha256"], timestamp=row["ts"])
        if not eligible:
            report["skipped"] += 1


def yara_scan(case, report, text, source, memory, progress, cancel, symbols=""):
    try:
        import yara
    except ImportError as exc:
        raise ValueError(
            "The YARA engine could not load. Repair the ArtifactIQ installation or "
            "install yara-python in the Python environment running ArtifactIQ, "
            "then restart the app. No evidence was scanned."
        ) from exc
    try:
        rules = yara.compile(source=text, includes=False, error_on_warning=True)
    except yara.Error as exc:
        raise ValueError(f"YARA compilation failed. {exc}") from exc
    report["engine_version"] = yara.__version__
    reader = EvidenceReader()
    files = case.conn().execute("SELECT * FROM files WHERE source_id=? AND deleted=0 AND is_dir=0 ORDER BY id",
                                (source["id"],))
    for f in files:
        if cancel():
            raise Cancelled()
        is_memory = f["ext"].lower() in MEMORY
        if is_memory != memory:
            continue
        report["examined"] += 1
        progress(f"{report['engine']} · {f['path']}")
        if (not memory and f["size"] > FILE_LIMIT) or (memory and source["kind"] == "image"):
            report["skipped"] += 1
            continue
        baseline = f["sha256"] or (source["sha256"] if source["kind"] == "file" else None)
        try:
            if memory:
                if not baseline:
                    raise ValueError("Import the RAM dump with a SHA-256 baseline before scanning.")
                path = reader.local_path(source, f)
                before = path.stat()
            digest = hashlib.sha256()
            buf = bytearray()
            for chunk in reader.iter_chunks(source, f):
                if cancel():
                    raise Cancelled()
                digest.update(chunk)
                if not memory:
                    if len(buf) + len(chunk) > FILE_LIMIT:
                        raise ValueError("File exceeds the scan limit.")
                    buf.extend(chunk)
            sha = digest.hexdigest()
            if baseline and baseline != sha:
                raise ValueError(f"SHA-256 mismatch for {f['path']}")
            if memory:
                timeout = memory_timeout(before.st_size)
                progress(f"YARA · scanning dump {f['name']} (limit {timeout // 60} min)")
                matches = rules.match(filepath=str(path), timeout=timeout)
                attribution = {}
                if matches:
                    from .attribution import attribute
                    attribution = attribute(case, f, path, sha, matches[:max(0, HIT_LIMIT - len(report["hits"]))],
                                            rules, symbols, progress, cancel)
                after = path.stat()
                if (before.st_ino, before.st_mtime_ns, before.st_size) != (after.st_ino, after.st_mtime_ns, after.st_size):
                    raise ValueError("Dump changed during scanning.")
            else:
                matches = rules.match(data=bytes(buf), timeout=15)
            for match in matches:
                extra = {"attribution": attribution.get(match.rule)} if memory else {}
                hit(report, rule=match.rule, tags=match.tags, path=f["path"], file_id=f["id"], sha256=sha, **extra)
        except Cancelled:
            raise
        except (OSError, yara.Error, yara.TimeoutError) as exc:
            report["skipped"] += 1
            if len(report["errors"]) < 20:
                report["errors"].append(f"{f['path']} · {exc}")


def scan(case, source_id, engine, rule_path, progress=lambda _: None, cancel=lambda: False, *,
         symbols="", expected_rule_hash=None):
    source = case.get_source(source_id)
    if not source or source["status"] != "ready":
        raise ValueError("Choose an indexed source.")
    path = Path(rule_path)
    if not path.is_file() or path.stat().st_size > 2 * 1024 * 1024:
        raise ValueError("Select a rule file up to 2 MiB.")
    raw = path.read_bytes()
    if expected_rule_hash and hashlib.sha256(raw).hexdigest() != expected_rule_hash:
        raise ValueError("Scheduled rules changed. Review and select the rule file again.")
    if len(raw) > 2 * 1024 * 1024:
        raise ValueError("Rule file grew beyond 2 MiB.")
    text = raw.decode("utf-8-sig")
    report = dict(engine=engine, source_id=source_id, source=source["name"],
                  created=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                  rule_file=path.name, rule_sha256=hashlib.sha256(raw).hexdigest(),
                  examined=0, skipped=0, matches=0, hits=[], errors=[])
    if engine == "Sigma":
        sigma(case, report, text, progress, cancel)
    elif engine in ("YARA files", "YARA memory"):
        yara_scan(case, report, text, source, engine == "YARA memory", progress, cancel, symbols)
    else:
        raise ValueError("Unknown scanner.")
    if cancel():
        raise Cancelled()
    report["scanned"] = report["examined"] - report["skipped"]
    data = json.dumps(report, ensure_ascii=False, sort_keys=True)
    digest = hashlib.sha256(data.encode()).hexdigest()
    db = case.conn()
    with db:
        run = db.execute("INSERT INTO rule_runs(source_id,engine,created,report,digest) VALUES(?,?,?,?,?)",
                         (source_id, engine, report["created"], data, digest)).lastrowid
        case.log("Rule scan", f"#{run} {engine} / source #{source_id} / rules SHA-256 {report['rule_sha256']} / "
                 f"{report['scanned']} scanned / {report['skipped']} skipped / {report['matches']} hits / result SHA-256 {digest}")
    return run


def load_scan(case, run):
    row = case.conn().execute("SELECT report,digest FROM rule_runs WHERE id=?", (run,)).fetchone()
    if not row or hashlib.sha256(row["report"].encode()).hexdigest() != row["digest"]:
        raise ValueError("Missing or modified scan result.")
    entry = case.conn().execute("SELECT details FROM custody WHERE action='Rule scan' AND details LIKE ?",
                                (f"#{int(run)} %",)).fetchone()
    if not entry or not entry["details"].endswith("result SHA-256 " + row["digest"]):
        raise ValueError("Scan digest differs from the custody record.")
    return dict(json.loads(row["report"]), run=run, digest=row["digest"])

