"""Exercise the investigation through the desktop case and QAction workflows."""
import csv
import json
import os
import sys
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from PySide6.QtCore import QSettings
from PySide6.QtGui import QFont, QFontDatabase
from PySide6.QtWidgets import QApplication, QFileDialog

from artifactiq.core.case import Case
from artifactiq.core.reports import export_report
from artifactiq.forensics.acquisition import acquire, verify_evidence
from artifactiq.forensics.fsimage import Cancelled, EvidenceReader
from artifactiq.forensics.ingest import ingest_source
from artifactiq.forensics.modules import run_modules
from artifactiq.ui.main_window import MainWindow
from artifactiq.ui.theme import QSS


class InvestigationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        cls.app.setStyle("Fusion")
        fonts = Path(os.getenv("WINDIR", "/")) / "Fonts"
        for name in ("segoeui.ttf", "segoeuib.ttf", "consola.ttf"):
            if (fonts / name).is_file():
                QFontDatabase.addApplicationFont(str(fonts / name))
        cls.app.setFont(QFont("Segoe UI", 10))
        cls.app.setStyleSheet(QSS)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.case = Case.create(self.root, "QA-workstation", "Examiner")
        settings = QSettings(str(self.root / "settings.ini"), QSettings.IniFormat)
        with patch("artifactiq.ui.main_window.QSettings", return_value=settings):
            self.win = MainWindow()
        self.win.resize(1180, 760)
        self.win.load_case(self.case)
        self.win.show()
        self.source = self.root / "activity.json"
        self.events = [
            dict(event_id=4625, timestamp="2026-01-05T13:00:00Z", user="sam", computer="WS1", message="Failed logon for sam"),
            dict(event_id=4624, timestamp="2026-01-05T13:10:00Z", user="sam", computer="WS1", message="Successful logon for sam"),
            dict(event_id=1102, user="sam", computer="WS1", message="Audit log cleared <unknown time>"),
        ]
        self.source.write_text(json.dumps(self.events), encoding="utf-8")
        self.sid = self.case.add_source("file", "Workstation events", str(self.source))
        self.win.start_ingest(self.sid, True)
        self.wait_job()

    def wait_job(self):
        deadline = time.monotonic() + 45
        while self.win._worker is not None and time.monotonic() < deadline:
            self.app.processEvents()
            time.sleep(0.005)
        self.app.processEvents()
        self.assertIsNone(self.win._worker)

    def shot(self, name):
        if folder := os.getenv("ARTIFACTIQ_QA_SHOTS"):
            Path(folder).mkdir(exist_ok=True, parents=True)
            self.app.processEvents()
            self.assertTrue(self.win.grab().save(str(Path(folder) / (name + ".png"))))

    def tearDown(self):
        from PySide6.QtCore import QEvent
        self.win.close()
        self.win.deleteLater()
        self.app.sendPostedEvents(None, QEvent.DeferredDelete)
        self.app.processEvents()
        self.case.close_connection()
        self.temp.cleanup()

    def test_workflow(self):
        self.win.a_analyze.trigger()
        self.wait_job()
        result = self.win.result
        self.assertEqual(result["event_count"], 3)
        self.assertEqual(result["undated_event_count"], 1)
        self.assertIs(self.win.pages.currentWidget(), self.win.report)
        self.assertGreater(result["risk"]["score"], 0)
        self.shot("report")
        self.win.select_node("predictions")
        scenarios = result["predictions"]
        self.assertTrue(any(p["match_id"] for p in scenarios))
        self.shot("predictions")
        self.win.a_graph.trigger()
        graph = self.win.graph
        graph.search.setText("user:sam")
        self.assertEqual(graph.pick.currentData(), "user:sam")
        self.assertEqual(len(graph.links["user:sam"]), 3)
        graph.focus_node(graph.links["user:sam"][0][0])
        self.assertTrue(graph.open.isEnabled())
        self.shot("graph")
        self.win.a_branches.trigger()
        branches = self.win.branches
        branches.state.setCurrentText("Inconclusive")
        branches.notes.setPlainText("Awaiting authentication records.")
        branches.save.click()
        self.shot("branches")
        self.win.a_analyze.trigger()
        self.wait_job()
        self.win.close_case()
        reopened = Case.open(self.case.folder)
        self.win.load_case(reopened)
        self.win.select_node("branches")
        self.assertEqual(branches.state.currentText(), "Inconclusive")
        self.assertEqual(branches.notes.toPlainText(), "Awaiting authentication records.")
        self.win.select_node("login_activity")
        self.assertEqual(self.win.timeline.model.rowCount(), 2)
        self.win.a_timeline.trigger()
        timeline = self.win.timeline
        self.assertEqual(timeline.kind.currentText(), "All events")
        timeline.kind.setCurrentText("Unknown time")
        self.assertEqual(timeline.model.rowCount(), 1)
        timeline.kind.setCurrentText("Artifacts only")
        timeline.search.setText("logon")
        timeline.refresh()
        self.assertEqual(timeline.model.rowCount(), 2)
        timeline.LIMIT = 1
        timeline.refresh()
        timeline.next.click()
        self.assertEqual(timeline.offset, 1)
        path = self.root / "timeline.csv"
        with patch.object(QFileDialog, "getSaveFileName", return_value=(str(path), "")):
            timeline.export.click()
        with path.open(encoding="utf-8-sig", newline="") as stream:
            self.assertEqual(len(list(csv.reader(stream))), 3)
        self.shot("timeline")
        self.win.a_report.trigger()
        for _, kind in self.win.report.FORMATS:
            output = self.root / ("report." + kind)
            from artifactiq.core.custody import compare, read_checkpoint
            side = export_report(reopened, self.win.result, output, kind)
            self.assertEqual(compare(reopened, read_checkpoint(side)), 0)
            if kind in ("json", "manifest", "custody"):
                import json
                obj = json.loads(output.read_text(encoding="utf-8"))
                cp = (obj[-1] if kind == "custody" else obj)["custody_checkpoint"]
                self.assertEqual(compare(reopened, cp), 1)
            self.assertGreater(output.stat().st_size, 20)
            if kind == "pdf":
                self.assertTrue(output.read_bytes().startswith(b"%PDF"))
            if kind == "html":
                self.assertIn("&lt;unknown time&gt;", output.read_text(encoding="utf-8"))
        self.assertTrue(reopened.verify_custody()[0])
        self.win.close_case()
        reopened.close_connection()

    def test_setupapi_local_time_and_priority(self):
        from artifactiq.core.reports import report_html
        path = self.root / "setupapi.dev.log"
        path.write_text(">>>  [Device Install - USBSTOR\\Disk\\TEST]\n"
                        ">>>  Section start 2026/12/14 11:32:10.100\n")
        sid = self.case.add_source("file", "USB", str(path))
        ingest_source(self.case, sid, False)
        run_modules(self.case, EvidenceReader(), sid)
        self.win.timeline.set_case(self.case)
        self.win.refresh_tree()
        self.win.select_node("artifacts", category="USB Devices")
        page = self.win.artifacts
        self.assertIn("11:32:10 local", page.model.index(0, 0).data())
        page.open_usb.click()
        t = self.win.timeline
        self.assertIs(self.win.pages.currentWidget(), t)
        self.assertEqual(t.model.rowCount(), 1)
        self.assertEqual(t.model.index(0, 0).data(), "2026-12-14 11:32:10 local")
        self.assertTrue(t.hist.isHidden())
        t.view.selectRow(0)
        self.assertIn("UTC offset unknown", self.win.detail.meta_view.toPlainText())
        t.reset_filters()
        self.assertGreater(t.model.rowCount(), 1)
        result = self.win.investigation()
        risk = result["risk"]
        self.assertEqual(sum(r["points"] for r in risk["contributions"]), risk["points"])
        self.assertIn("Score breakdown", report_html(self.case, result))

    def test_empty_cancel_and_altered_source(self):
        for key in ("graph", "branches", "predictions", "report", "timeline"):
            self.win.select_node(key)
        run_modules(self.case, self.win.reader, self.sid)
        with self.assertRaises(Cancelled):
            run_modules(self.case, self.win.reader, self.sid, cancel=lambda: True)
        self.assertEqual(self.case.scalar("SELECT COUNT(*) FROM artifacts"), 3)
        self.source.write_text("[]" + " " * self.source.stat().st_size, encoding="utf-8")
        summary = verify_evidence(self.case, lambda _: None, lambda: False)
        self.assertIn("SHA-256 mismatch", summary)
        with self.assertRaises(ValueError):
            export_report(self.case, self.win.investigation(), self.source, "json")

    @unittest.skipUnless(os.name == "nt", "Windows acquisition")
    def test_targeted_acquisition(self):
        from contextlib import nullcontext
        def export(channel, destination, query):
            self.assertEqual(channel, "Security")
            self.assertIn("4625", query)
            destination.write_bytes(b"test acquisition bytes")

        with patch("artifactiq.forensics.acquisition.export_events", side_effect=export), \
             patch("artifactiq.forensics.acquisition.native_events", return_value=nullcontext((1, []))):
            sid = acquire(self.case, "Login activity", lambda _: None, lambda: False)
        self.assertEqual(len(self.case.rows("SELECT id FROM files WHERE source_id=? AND sha256 IS NOT NULL", (sid,))), 1)
        self.assertIn("0 failed", verify_evidence(self.case, lambda _: None, lambda: False))

    def test_visit_table_and_changed_branch_support(self):
        history = self.root / "Chrome_History.sqlite"
        db = sqlite3.connect(history)
        with db:
            db.execute("CREATE TABLE urls(id INTEGER, url TEXT, title TEXT, visit_count INTEGER)")
            db.execute("CREATE TABLE visits(url INTEGER, visit_time INTEGER)")
            db.execute("INSERT INTO urls VALUES(1,'https://example.invalid','Example',2)")
            db.executemany("INSERT INTO visits VALUES(1,?)", [(13200000000000000,), (13200001000000000,)])
        db.close()
        other = self.case.add_source("file", "Browser", str(history))
        ingest_source(self.case, other)
        run_modules(self.case, EvidenceReader(), other)
        run_modules(self.case, EvidenceReader(), self.sid)
        self.assertEqual(self.case.scalar("SELECT COUNT(*) FROM artifacts WHERE type='Visited page'"), 2)
        ids = [r[0] for r in self.case.rows("SELECT id FROM artifacts ORDER BY id")]
        run_modules(self.case, EvidenceReader(), other)
        self.assertEqual(ids, [r[0] for r in self.case.rows("SELECT id FROM artifacts ORDER BY id")])
        self.win.refresh_tree()
        self.win.select_node("branches")
        # Priority order depends on context. Review the authentication branch.
        page = self.win.branches
        page.list.setCurrentRow(next(i for i, b in enumerate(page.branches) if b["technique_id"] == "T1110"))
        self.win.branches.state.setCurrentText("Dismissed")
        self.win.branches.notes.setPlainText("Known account.")
        self.win.branches.save.click()
        extra = self.root / "additional.json"
        extra.write_text(json.dumps(self.events[0]), encoding="utf-8")
        sid = self.case.add_source("file", "Additional log", str(extra))
        ingest_source(self.case, sid)
        run_modules(self.case, EvidenceReader(), sid)
        self.win.refresh_tree()
        self.win.select_node("branches")
        # Priority order depends on context. Review the authentication branch.
        page = self.win.branches
        page.list.setCurrentRow(next(i for i, b in enumerate(page.branches) if b["technique_id"] == "T1110"))
        self.assertEqual(self.win.branches.state.currentText(), "Open")
        self.assertEqual(self.win.branches.notes.toPlainText(), "Known account.")
        self.assertIn("Supporting evidence changed", self.win.branches.description.toPlainText())


if __name__ == "__main__":
    unittest.main()
