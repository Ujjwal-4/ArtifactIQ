"""Paginated A4 report. Evidence and narrative are always rendered as escaped text."""
import hashlib
from io import BytesIO
import os
from pathlib import Path
import tempfile
from xml.sax.saxutils import escape

from .brief import SECTIONS
from .reports import check_output
from .custody import companion, snapshot


def render(facts, sections, origin):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak

    fonts = Path(os.environ.get("WINDIR", "C:/Windows")) / "Fonts"
    for alias, file, fallback in (("Body", "segoeui.ttf", "Vera.ttf"), ("Strong", "segoeuib.ttf", "VeraBd.ttf")):
        if alias not in pdfmetrics.getRegisteredFontNames():
            pdfmetrics.registerFont(TTFont(alias, str(fonts / file) if (fonts / file).exists() else fallback))
    ink, teal, muted = "#122B44", "#006963", "#465D72"
    stream = BytesIO()
    doc = SimpleDocTemplate(stream, pagesize=A4, leftMargin=42, rightMargin=42, topMargin=67,
                            bottomMargin=56, title="ArtifactIQ | Forensic assessment", author="ArtifactIQ")
    story = []
    width = doc.width - 12

    def decorate(canvas, document):
        canvas.setFillColor(colors.HexColor(ink))
        canvas.rect(0, A4[1]-48, A4[0], 48, fill=1, stroke=0)
        canvas.setFillColor(colors.white)
        canvas.setFont("Strong", 14)
        canvas.drawString(48, A4[1]-30, "ArtifactIQ")
        canvas.setFont("Body", 9)
        canvas.drawRightString(A4[0]-48, A4[1]-29, "DIGITAL FORENSICS    /    CONFIDENTIAL")
        canvas.setStrokeColor(colors.HexColor("#CBD9DE"))
        canvas.line(48, 42, A4[0]-48, 42)
        canvas.setFillColor(colors.HexColor(muted))
        canvas.drawString(48, 26, "Investigator review required   /   " + facts["created"][:10])
        canvas.drawRightString(A4[0]-48, 26, f"ArtifactIQ     /     {document.page:02d}")

    def para(value, size=10, color=ink, bold=False, gap=6, keep=False):
        style = ParagraphStyle("text", fontName="Strong" if bold else "Body", fontSize=size,
                               leading=size*1.37, textColor=colors.HexColor(color), spaceAfter=gap,
                               keepWithNext=keep, splitLongWords=True)
        return Paragraph(escape(str(value)).replace("\n", "<br/>"), style)

    def heading(number, title):
        story.extend([para(number, 9, teal, True, 3, True), para(title, 23, ink, True, 12, True)])

    def section(label, body):
        story.extend([Spacer(1, 6), para(label, 12, teal, True, 4, True), para(body)])

    def table(headers, rows, fractions):
        grid = [[para(v, 9, "#FFFFFF", True, 0) for v in headers]]
        grid.extend([[para(v, 9, ink, False, 0) for v in row] for row in rows])
        t = Table(grid, colWidths=[width*x for x in fractions], repeatRows=1, splitInRow=1)
        t.setStyle(TableStyle([("BACKGROUND", (0,0), (-1,0), colors.HexColor(teal)),
                               ("ROWBACKGROUNDS", (0,1), (-1,-1), [colors.HexColor("#EAF3F4"),colors.HexColor("#F5F8FA")]),
                               ("VALIGN", (0,0), (-1,-1), "TOP"), ("TOPPADDING",(0,0),(-1,-1),6),
                               ("BOTTOMPADDING",(0,0),(-1,-1),6)]))
        story.extend([t, Spacer(1, 10)])

    a = facts["aggregate"]
    heading("01    /    CASE OVERVIEW", "Forensic assessment")
    story.extend([para(facts["name"], 16, teal, True),
                  para(f"Examiner: {facts['examiner']}   |   Report generated: {facts['created']}", 9, muted),
                  para(f"Analysis snapshot: {facts['analyzed']}   |   Narrative: {origin}", 9, muted, gap=12)])
    table(["Events", "Undated", "Sources", "Review priority"],
          [[f"{a['events']:,}", a["undated"], len(facts["sources"]), f"{a['triage_priority']} / 100"]], [.25]*4)
    if not facts["custody"][0]:
        story.append(para("CAUTION   /   Custody verification failed. Resolve before relying on this report.",10,"#A32F18",True))
    section(SECTIONS["summary"], sections["summary"])
    section(SECTIONS["impact"], sections["impact"])
    section("Activity classification", f"{facts['label'].rstrip('.')}. The score prioritizes investigation. It cannot establish "
            "vulnerability, compromise or intent. Unflagged events may still require review.")
    table(["Rule-based classification", "Records"], [(k, f"{v:,}") for k,v in a["activity"].items()], [.75,.25])
    story.append(para("Observed UTC range: " + " to ".join(str(facts["scope"][k] or "Unknown") for k in ("start","end")),9,muted))

    story.append(PageBreak())
    heading("02    /    LOCAL ANALYSIS", "Evidence and review decisions")
    story.append(para("One example per elevated rule, with supporting artifact IDs where available. "
                      "Counts may overlap across acquisitions. Use the full analysis export for the complete timeline."))
    if facts["examples"]:
        table(["UTC / artifact references", "Rule and observed basis", "Count"],
              [(str(e["timestamp_utc"] or "Unknown")+"\n"+", ".join([e["phase4_id"], *e["supporting_refs"]]),
                e["activity_rule"]+"\n"+e["activity_reason"], a["rules"][e["activity_rule"]]) for e in facts["examples"]],
              [.33,.56,.11])
    else:
        story.append(para("No elevated activity rules matched the parsed timeline."))
    section("ATT&CK and investigative leads", f"{a['prediction_groups']} prediction groups. Predictions and "
            "technique mappings are hypotheses. Validate them against independent evidence.")
    if facts["branches"]:
        table(["Technique", "Review", "Recommended check"],
              [(b["technique_id"], b.get("status","Open"), b["next_step"]) for b in facts["branches"]], [.19,.21,.60])
    if a["technique_indicators"]:
        story.append(para("Most frequent mappings (up to 12): " + "   /   ".join(
            f"{k} ({v})" for k,v in a["technique_indicators"].items()), 9, muted))
    if facts.get("scans"):
        section("Local rule scans", "Latest ten runs at most. Review matches against the source. "
                "Skipped items include records outside the rule scope.")
        table(["Run / source", "Engine", "Scanned", "Skipped", "Matches"],
              [(f"#{s['run']} / #{s['source_id']}", s["engine"], s["scanned"], s["skipped"], s["matches"])
               for s in facts["scans"]], [.23, .27, .17, .16, .17])
    section("Memory evidence", "Saved Volatility results were compared by image digest where available. "
            "No new memory scan was performed." if facts["memory"] else "No hashed RAM image was available.")
    for mem in facts["memory"]:
        detail = "Comparison unavailable or incomplete." if "unavailable" in mem else (
            f"Captured {mem['capture']}   /   Runs {mem['runs']}\n" +
            "   /   ".join(f"{k}: {v}" for k,v in mem["counts"].items()) + f"   /   Unlinked endpoints: {mem['unlinked']}")
        story.append(para(f"Source {mem['source']}   /   {detail}\nSHA-256: {mem['digest']}",9))

    story.append(PageBreak())
    heading("03    /    RECOMMENDATIONS", "Response and prevention")
    story.append(para(f"{origin}. These proposed actions require examiner review and authorization. "
                      "No remediation has been performed by this report.", 10, muted))
    for key in ("validation","precautions","containment","recovery","prevention","limitations"):
        section(SECTIONS[key], sections[key])
    story.append(PageBreak())
    heading("04    /    VERIFICATION", "Scope and evidence integrity")
    ok, bad, checked = facts["custody"]
    section("Chain of custody", (f"Internal hash links checked across {checked} entries." if ok else
            f"Verification failed at entry {bad}.") + " This check covers the recorded chain at report preparation. "
            "Source bytes were not independently rehashed during export.")
    if cp := facts.get("custody_checkpoint"):
        section("Custody checkpoint before export", f"{cp['entry_count']} entries. Internal consistency only.")
        section("Head SHA-256", cp["entry_hash"])
        section("Ledger SHA-256", cp["ledger_sha256"])
    if facts["sources"]:
        table(["ID", "Evidence source", "Type", "Status"],
              [(s["id"], s["name"], s["kind"], s["status"]) for s in facts["sources"]], [.09,.51,.19,.21])
    section("Method and limitations", "ArtifactIQ normalizes timestamps, groups related observations and applies "
            "context rules. The highest activity tier sets a base of 0, 20, 60 or 90 points. Up to two other "
            "distinct rules at that tier add five points each. Repetition adds no points. Memory findings are "
            "reported separately. Preserve the original case, evidence manifest and custody export with this summary.")
    section("Examiner review", "Confirm source coverage, resolve outstanding leads and document any changes to "
            "the assessment before distribution.")
    story.extend([Spacer(1,22), para("Reviewer _________________________        Date ______________        Signature __________________",9,muted)])
    doc.build(story, onFirstPage=decorate, onLaterPages=decorate)
    return stream.getvalue()


def save_pdf(case, facts, sections, origin, path):
    check_output(case, path)
    cp = snapshot(case)
    data = render(dict(facts, custody_checkpoint=cp, custody=(True, None, cp['entry_count'])), sections, origin)
    with tempfile.NamedTemporaryFile(dir=Path(path).parent, delete=False) as tmp:
        target = Path(tmp.name)
    try:
        target.write_bytes(data)
        os.replace(target, path)
    finally:
        target.unlink(missing_ok=True)
    case.log("Assessment PDF exported", f"{origin} / {path} / SHA-256 {hashlib.sha256(data).hexdigest()}")
    return companion(case, path)
