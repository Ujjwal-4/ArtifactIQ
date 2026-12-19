"""Case reports and exports derived from the current investigation."""
import csv
import hashlib
import html
import json
from pathlib import Path
from collections import Counter

from ..forensics.rule_scan import load_scan
from .custody import companion, snapshot
from ..forensics.activity import priority_label
from ..forensics.explanation import deterministic_explanation


def esc(value):
    return html.escape(str(value if value is not None else ""))


def evidence_key(branch, events):
    # Parser row IDs may change on reanalysis. Review the same evidence by content.
    digest = hashlib.sha256()
    signatures = []
    for ref in branch["event_refs"]:
        event = events[ref]
        fields = {k: v for k, v in event.items() if k not in ("artifact_id", "phase4_id", "activity_level", "activity",
                                                                     "activity_rule", "activity_reason", "supporting_refs")}
        signatures.append(json.dumps(fields, sort_keys=True, ensure_ascii=False))
    for signature in sorted(signatures):
        digest.update(signature.encode() + b"\0")
    return digest.hexdigest()


def reviewed_branches(case, result):
    events = {e["phase4_id"]: e for e in result["timeline"]}
    saved = {r["technique"]: r for r in case.rows("SELECT * FROM branch_reviews")}
    for branch in result["next_steps"]:
        key = evidence_key(branch, events)
        review = saved.get(branch["technique_id"])
        current = review and key == review["evidence_key"]
        branch.update(evidence_key=key, status=review["status"] if current else "Open",
                      notes=review["notes"] if review else "", needs_review=bool(review and not current))


def save_review(case, branch, status, notes):
    if status not in ("Open", "Confirmed", "Dismissed", "Inconclusive"):
        raise ValueError("Unknown review status.")
    with case.conn() as db:
        db.execute("INSERT OR REPLACE INTO branch_reviews VALUES(?,?,?,?)",
                   (branch["technique_id"], status, notes, branch["evidence_key"]))
        case.log("Investigation branch reviewed", f"{branch['technique_id']} / {status}: {notes}")
    branch.update(status=status, notes=notes, needs_review=False)


def report_html(case, result, full=False, checkpoint=None):
    summary = deterministic_explanation(case.name, result)
    body = [f"<h1>{esc(case.name)}</h1><p>Examiner · {esc(case.examiner)} &nbsp; | &nbsp; "
            f"Generated · {esc(result['generated_at'])}</p>"]
    if full:
        cp = checkpoint or snapshot(case)
        body.append(f"<h2>Custody checkpoint before export</h2><p>{cp['entry_count']} entries · Internal consistency only</p>"
                    f"<p>Head SHA-256 · {cp['entry_hash']}</p><p>Ledger SHA-256 · {cp['ledger_sha256']}</p>")
    if not result["event_count"]:
        body.append("<p>Add a data source and run analysis to generate findings.</p>")
    else:
        body.extend(["<h2>Investigation priority</h2>", f"<h1>{result['risk']['score']} / 100 · {esc(priority_label(result))}</h1>",
                     "<p>These rules prioritize review. They do not measure vulnerability or prove compromise. "
                     "ATT&CK mappings and predictions are reviewed separately. Missing logs can limit the assessment.</p>",
                     f"<p>{esc(summary['executive_summary'])}</p>"])
        risk = result["risk"]
        body.append("<h2>Activity classification</h2>")
        for level, count in risk["counts"].items():
            body.append(f"<p><b>{esc(level)}</b> · {count:,} records</p>")
        body.append("<h3>Score breakdown</h3><p>Highest tier sets the base (0, 20, 60 or 90). "
                    "Up to two other distinct rules at the same elevated tier add five points each. "
                    "Repeated matches add zero.</p>")
        for item in risk["contributions"]:
            body.append(f"<p>{esc(item['rule'])} · {item['matches']:,} records · {item['points']} points</p>")
        shown = set()
        for e in sorted(result["timeline"], key=lambda e: -e["activity_level"]):
            if e["activity_level"] and e["activity_rule"] not in shown:
                shown.add(e["activity_rule"])
                refs = ", ".join([e["phase4_id"], *e["supporting_refs"]])
                body.append(f"<p><b>{esc(e['activity'])} · {esc(e['activity_rule'])}</b><br>"
                            f"{esc(e['activity_reason'])} ({esc(refs)})</p>")
    scans = case.rows("SELECT id FROM rule_runs ORDER BY id DESC")
    if scans:
        body.append("<h2>Local rule scans</h2><p>Historical matches require review. They do not change triage priority.</p>")
        for item in scans if full else scans[:10]:
            try:
                r = load_scan(case, item["id"])
            except ValueError as exc:
                if full:
                    raise
                body.append(f"<p>Scan #{item['id']} omitted. {esc(exc)}</p>")
                continue
            body.append(f"<p><b>#{r['run']} {esc(r['engine'])} · {esc(r['rule_file'])}</b> · {esc(r['source'])} "
                        f"· {esc(r['created'])}<br>{r['scanned']} scanned · {r['skipped']} skipped or out of scope "
                        f"· {r['matches']} hits · {len(r['hits'])} saved<br>Rule SHA-256 · {esc(r['rule_sha256'])}</p>")
            for h in r["hits"] if full else r["hits"][:5]:
                ref = f"artifact-{h['artifact']}" if "artifact" in h else f"file-{h['file_id']}"
                tags = ", ".join(h.get("techniques", h.get("tags", [])))
                body.append(f"<p>{esc(h['rule'])} · {esc(tags)} · {esc(ref)} · {esc(h['path'])}</p>")
    links = result.get("external_links", [])
    if links:
        body.append(f"<h2>Hayabusa alerts · {len(links):,}</h2>"
                    "<p>Candidate links require the same host, channel, event ID and record ID within one second. "
                    "These alerts may describe the same underlying record.</p>")
        for link in links if full else links[:30]:
            refs = ", ".join(link["candidates"]) or "No matching record"
            body.append(f"<p>{esc(link['alert'])} · {esc(link['title'])} · {esc(link['status'])} · {esc(refs)}</p>")
    body.append("<h2>Sources</h2>")
    source_counts = Counter(e["source_id"] for e in result["timeline"])
    for s in case.list_sources():
        body.append(f"<p>{esc(s['name'])} · {esc(s['kind'])} · {esc(s['status'])} · "
                    f"{source_counts[s['id']]} parsed events</p>")
    body.append("<h2>Investigation branches</h2>")
    for b in result["next_steps"]:
        body.append(f"<p><b>{esc(b['title'])}</b> · Priority {b['priority_score']} · {esc(b['status'])}<br>"
                    f"{esc(b['next_step'])}<br>{esc(b['notes'])}</p>")
    if not result["next_steps"]:
        body.append("<p>No rule-supported leads in the parsed evidence.</p>")
    if full and result["predictions"]:
        body.append("<h2>Activity predictions</h2>")
        for prediction in result["predictions"]:
            body.append(f"<h3>{esc(prediction['category'])} · {esc(prediction['title'])} · {esc(prediction['subject'])}</h3>"
                        f"<p>{esc(prediction['context'])} · {prediction['minutes']} minute window · "
                        f"{prediction['count']} triggers · {prediction['matched']} distinct candidate records<br>"
                        f"{esc(prediction['advice'])}</p>")
            for link in prediction["links"]:
                match = f" → artifact-{link['match_id']} (+{link['elapsed']:g}s)" if link["match_id"] else ""
                body.append(f"<p>artifact-{link['trigger_id']}{match} · {esc(link['status'])} · {esc(link['reason'])}</p>")
                if link.get("checks"):
                    if "history" in link:
                        body.append(f"<p>First observed actions across {link['history']} prior sessions on this host "
                                    "of the same type. Counts reflect log coverage, not probabilities.</p>")
                    for check in link["checks"]:
                        aid = check["match_id"]
                        result_label = f"artifact-{aid} (+{check['elapsed']:g}s)" if aid else "No linked record"
                        if check.get("method"):
                            result_label += " · " + esc(check["method"])
                        frequency = f" · first in {check['first']}" if "first" in check else ""
                        body.append(f"<p>{esc(check['title'])}{frequency} · {result_label}</p>")
    body.append("<h2>ATT&amp;CK findings</h2>")
    findings = result["findings"] if full else result["findings"][:12]
    for f in findings:
        body.append(f"<p><b>{esc(f['technique_id'])} · {esc(f['technique'])}</b> · {esc(f['severity'])}<br>"
                    f"{esc(f['basis'])} · {esc(f['event_ref'])}</p>")
    if full:
        body.append("<h2>Parsed event timeline (UTC)</h2>")
        for e in result["timeline"]:
            body.append(f"<p>{esc(e['timestamp_utc'] or 'Unknown time')} · {esc(e['phase4_id'])} · "
                        f"{esc(e['source'])} · {esc(e['evidence_path'])}<br>{esc(e['detail'])}<br>"
                        f"{esc(e['activity'])} · {esc(e['activity_reason'])} {esc(', '.join(e['supporting_refs']))}</p>")
    elif len(result["findings"]) > len(findings):
        body.append("<p>The full report includes all findings.</p>")
    return ("<!doctype html><html><head><meta charset='utf-8'><style>"
            "body{font-family:'Segoe UI',sans-serif;color:#24364b} h1{color:#153e59} "
            "h2{color:#14645e;margin-top:20px} p{margin:5px 0 9px}</style></head><body>"
            + "".join(body) + "</body></html>")


def check_output(case, path):
    dest = Path(path).resolve()
    if dest == case.db_path.resolve() or dest.parent == case.folder.resolve() and dest.name.startswith("case.db-"):
        raise ValueError("Choose a destination outside the case database.")
    for source in case.list_sources():
        root = Path(source["path"]).resolve()
        if root == dest or root in dest.parents:
            raise ValueError("Choose a destination outside the evidence source.")


def export_report(case, result, path, kind):
    from PySide6.QtGui import QTextDocument, QPdfWriter
    check_output(case, path)
    rows = [dict(r) for r in case.rows("SELECT * FROM custody ORDER BY id")] if kind == "custody" else None
    cp = snapshot(case, rows)
    if kind in ("html", "pdf"):
        content = report_html(case, result, full=True, checkpoint=cp)
        if kind == "html":
            Path(path).write_text(content, encoding="utf-8")
        else:
            doc = QTextDocument()
            doc.setHtml(content)
            writer = QPdfWriter(str(path))
            writer.setTitle(case.name)
            doc.print_(writer)
            del writer
            if not Path(path).is_file() or Path(path).stat().st_size == 0:
                raise OSError("Could not write PDF.")
    elif kind == "csv":
        with open(path, "w", encoding="utf-8-sig", newline="") as stream:
            cols = ["activity", "activity_reason", "severity", "technique_id", "technique", "basis", "event_ref", "timestamp_utc", "source"]
            cols += ["custody_entry_count", "custody_entry_hash", "custody_ledger_sha256"]
            writer = csv.DictWriter(stream, fieldnames=cols, extrasaction="ignore")
            writer.writeheader()
            for finding in result["findings"]:
                writer.writerow(dict(finding, custody_entry_count=cp["entry_count"],
                                     custody_entry_hash=cp["entry_hash"], custody_ledger_sha256=cp["ledger_sha256"]))
    else:
        obj = result
        if kind == "json":
            obj = dict(result, rule_scans=[load_scan(case, row["id"]) for row in
                                           case.rows("SELECT id FROM rule_runs ORDER BY id")])
        if kind == "manifest":
            obj = {"sources": [dict(s) for s in case.list_sources()],
                   "hashed_files": [dict(f) for f in case.rows("SELECT source_id,path,size,sha256 FROM files WHERE sha256 IS NOT NULL")]}
        elif kind == "custody":
            obj = rows
            obj[-1]["custody_checkpoint"] = cp
        if kind != "custody":
            obj = dict(obj, custody_checkpoint=cp)
        Path(path).write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")
    case.log("Report exported", f"{kind} / {path}")
    return companion(case, path)
