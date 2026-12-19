import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox

from artifactiq.core.case import Case
from artifactiq.core.reports import export_report, report_html, reviewed_branches
from artifactiq.forensics.fsimage import Cancelled, EvidenceReader
from artifactiq.forensics.ingest import ingest_source
from artifactiq.forensics.investigation import analyze_case
from artifactiq.forensics.modules import run_modules
from artifactiq.forensics.rule_scan import load_scan, memory_timeout, scan
from artifactiq.forensics.sigma_rules import compile_sigma, applies
from artifactiq.ui.main_window import MainWindow

DEMO = Path(__file__).resolve().parents[1] / "examples"
SIGMA = DEMO / "rules/office.yml"
YARA = DEMO / "rules/demo.yar"


class ScanTests(unittest.TestCase):
    def test_dump_timeout_bounds(self):
        self.assertEqual(memory_timeout(1024), 180)
        self.assertEqual(memory_timeout(18010341376), 1020)
        self.assertEqual(memory_timeout(128 * 1024**3), 1800)

    def test_missing_yara_engine(self):
        with patch.dict("sys.modules", {"yara": None}):
            with self.assertRaisesRegex(ValueError, "yara-python.*No evidence was scanned"):
                scan(self.case, self.sid, "YARA files", YARA)
        self.assertFalse(self.case.rows("SELECT id FROM rule_runs"))

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.case = Case.create(self.root, "Training", "Examiner")
        self.addCleanup(self.case.close_connection)
        file = DEMO / "execution_checks.json"
        self.sid = self.case.add_source("file", "Office", str(file), file.stat().st_size)
        ingest_source(self.case, self.sid)
        run_modules(self.case, EvidenceReader(), self.sid)

    def test_sigma_and_yara(self):
        case = self.case
        for engine, path in [("Sigma", SIGMA), ("YARA files", YARA)]:
            report = load_scan(case, scan(case, self.sid, engine, path))
            self.assertEqual(report["matches"], 1)
            hit, = report["hits"]
            if engine == "Sigma":
                self.assertEqual(hit["techniques"], ["T1059.001"])
                self.assertIn("Office", case.get_artifact(hit["artifact"])["title"])
            else:
                self.assertEqual(hit["rule"], "ArtifactIQ_training_marker")
            self.assertTrue(hit["sha256"])
        result = analyze_case(case)
        from artifactiq.core import brief, brief_pdf
        facts = brief.prepare(case, result)
        self.assertEqual(len(facts["scans"]), 2)
        self.assertNotIn("scans", facts["aggregate"])
        self.assertTrue(brief_pdf.render(facts, brief.local_sections(facts), "Local").startswith(b"%PDF"))
        reviewed_branches(case, result)
        self.assertEqual(result["risk"]["score"], 0)
        self.assertIn("ArtifactIQ_training_marker", report_html(case, result, True))
        output = self.root / "export.json"
        export_report(case, result, output, "json")
        self.assertEqual(len(json.loads(output.read_text(encoding="utf8"))["rule_scans"]), 2)
        self.assertTrue(case.verify_custody()[0])
        case.conn().execute("UPDATE rule_runs SET report='{}' WHERE id=1")
        with self.assertRaises(ValueError):
            load_scan(case, 1)

    def test_yara_memory_and_integrity(self):
        path = self.root / "synthetic.raw"
        path.write_bytes(b"\x00Synthetic Office application started PowerShell\x00")
        sid = self.case.add_source("file", "Demo", str(path), path.stat().st_size)
        ingest_source(self.case, sid)
        r = load_scan(self.case, scan(self.case, sid, "YARA memory", YARA))
        self.assertEqual(r["matches"], 1)
        self.assertEqual(load_scan(self.case, scan(self.case, sid, "YARA files", YARA))["scanned"], 0)
        path.write_bytes(b"x" * path.stat().st_size)
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            scan(self.case, sid, "YARA memory", YARA)

    def test_cancel_and_bad_rules(self):
        with self.assertRaises(Cancelled):
            scan(self.case, self.sid, "Sigma", SIGMA, cancel=lambda: True)
        bad = self.root / "bad.yar"
        bad.write_text('include "another.yar"')
        with self.assertRaises(ValueError):
            scan(self.case, self.sid, "YARA files", bad)
        self.assertEqual(self.case.scalar("SELECT count(*) FROM rule_runs"), 0)
        raw = SIGMA.read_text()
        for text in (raw.replace("endswith", "re"), raw.replace("office and shell", "invalid"),
                     raw.replace("windows", "linux"), raw + "\nlevel: high\n"):
            with self.assertRaises(ValueError):
                compile_sigma(text)

    def test_multi_document_and_scope(self):
        text = SIGMA.read_text()
        rules = compile_sigma(text + "\n---\n" + text.replace("office and shell", "shell and not office"))
        self.assertEqual(len(rules), 2)
        self.assertTrue(rules[1][1](dict(image="powershell.exe", parentimage="explorer.exe")))
        self.assertFalse(rules[1][1](dict(image="powershell.exe", parentimage="winword.exe")))

    def test_condition_scope(self):
        src, test, _ = compile_sigma(SIGMA.read_text().replace("office and shell", "all of them and not (1 of office)"))[0]
        self.assertFalse(test(dict(image="powershell.exe", parentimage="winword.exe")))
        self.assertFalse(applies(src, dict(eventid=1, provider="Other")))
        self.assertTrue(applies(src, dict(eventid=4688, channel="Security")))

    def test_workbench(self):
        self.app = QApplication.instance() or QApplication([])
        settings = QSettings(str(self.root / "settings.ini"), QSettings.IniFormat)
        with patch("artifactiq.ui.main_window.QSettings", return_value=settings):
            win = MainWindow()
        self.addCleanup(win.close)
        win.load_case(self.case)
        win.select_node("rules")
        page = win.rules
        self.assertEqual(win.pages.currentWidget(), page)
        win._start_job = lambda name, job, done: done(job(lambda _: None, lambda: False), None)
        with patch.object(QFileDialog, "getOpenFileName", return_value=(str(SIGMA), "")):
            page.start()
        self.assertEqual(page.table.rowCount(), 1)
        self.assertTrue(page.inspect.isEnabled())
        page.search.setText("not-a-real-rule")
        self.assertFalse(page.inspect.isEnabled())
        with patch.object(QMessageBox, "exec", return_value=0):
            win.a_validate.trigger()


    def test_scheduled_memory(self):
        self.app = QApplication.instance() or QApplication([])
        settings = QSettings(str(self.root / "watch.ini"), QSettings.IniFormat)
        with patch("artifactiq.ui.main_window.QSettings", return_value=settings):
            win = MainWindow()
        self.addCleanup(win.close)
        win.load_case(self.case)
        page = win.rules
        page.engine.setCurrentIndex(2)
        page.period.setCurrentIndex(1)
        with patch.object(QFileDialog, "getOpenFileName", return_value=(str(YARA), "")):
            page.toggle_watch()
        self.assertEqual(page.timer.interval(), 7200000)
        path = self.root / "demo.raw"
        path.write_bytes(b"X" * 20 + b"Synthetic Office application started PowerShell")
        sid = self.case.add_source("file", "Demo", str(path), path.stat().st_size)
        ingest_source(self.case, sid)
        def execute(title, job, callback):
            callback(job(lambda _: None, lambda: False), None)
        with patch.object(win, "_start_job", side_effect=execute) as jobs:
            page.check_new()
            page.check_new()
            self.assertEqual(jobs.call_count, 1)
        self.assertIn("0x14", page.details.toPlainText())
        self.assertEqual(page.table.item(0, 3).text(), "Unattributed")
        win.close_case()
        self.assertFalse(page.timer.isActive())

    def test_scattered_strings_and_pinned_rules(self):
        path = self.root / "split.raw"
        path.write_bytes(b"first" + bytes(4096) + b"second")
        sid = self.case.add_source("file", "Demo", str(path), path.stat().st_size)
        ingest_source(self.case, sid)
        rule = self.root / "split.yar"
        rule.write_text('rule split { strings: $a="first" $b="second" condition: all of them }')
        with self.assertRaisesRegex(ValueError, "changed"):
            scan(self.case, sid, "YARA memory", rule, expected_rule_hash="bad")
        result = load_scan(self.case, scan(self.case, sid, "YARA memory", rule))
        a = result["hits"][0]["attribution"]
        self.assertEqual((a["page_count"], a["together"]), (2, 0))
        self.assertEqual(a["assessment"], "Unattributed")

    def test_process_and_network_identity(self):
        from artifactiq.forensics.attribution import enrich, assess
        from artifactiq.forensics.discrepancy import _time
        owner = dict(pid=56, name="MsMpEng.exe", virtual=4096, object_address=999, path="")
        process = {"PID": 56, "Offset(V)": 999, "ImageFileName": owner["name"],
                   "CreateTime": "2026-02-02T10:00:00Z", "Path": r"C:\ProgramData\Windows Defender\MsMpEng.exe"}
        endpoint = dict(PID=56, Owner=owner["name"], Created="2026-02-02T10:05:00Z", ForeignAddr="192.0.2.1")
        old = dict(endpoint, Created="2026-02-02T09:55:00Z", ForeignAddr="192.0.2.2")
        ctx = ([process], [endpoint, old], _time("2026-02-02T11:00:00Z"), {})
        p = enrich(owner, ctx)
        self.assertIn("192.0.2.1", p["network"])
        self.assertNotIn("192.0.2.2", p["network"])
        self.assertIn("Unavailable", enrich(dict(owner, object_address=123), ctx)["network"])
        a = assess([dict(processes=[p], mapping_count=1)], 1, 1, True, "test", False)
        self.assertEqual(a["assessment"], "Possible AV match")

    def test_translation_and_nonresident_pages(self):
        import struct
        from artifactiq.forensics.page_owner import resident_pages
        data = bytearray(4096 * 6)
        for index in range(1, 5):
            struct.pack_into("<Q", data, index * 4096, (index + 1) * 4096 + 1)
        self.assertEqual(list(resident_pages(data, 4096, {5})), [(5, 0)])
        data[4096] = 0
        self.assertEqual(list(resident_pages(data, 4096, {5})), [])

    def test_missing_symbols_and_shared_page(self):
        from artifactiq.forensics.attribution import map_pages, assess
        with patch("artifactiq.forensics.attribution.run_command", side_effect=OSError("missing symbols")):
            image = self.root / "missing.raw"
            image.write_bytes(bytes(1024 * 1024))
            mappings, reason = map_pages(image, "", {0}, lambda: False)
        self.assertFalse(mappings)
        self.assertIn("symbols", reason.lower())
        a = assess([dict(processes=[dict(name="shared.exe", path="")], mapping_count=2)],
                   1, 1, True, "test", False)
        self.assertIn("Shared page", " ".join(a["reasons"]))

