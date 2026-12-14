import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from PySide6.QtWidgets import QDialog, QTabWidget, QTextBrowser
from artifactiq.core.case import Case
from artifactiq.forensics.fsimage import EvidenceReader
from artifactiq.forensics.ingest import ingest_source
from artifactiq.forensics.modules import run_modules
from artifactiq.forensics.process_evidence import supporting_events
from artifactiq.ui.snapshot_diff import SnapshotPage

import os
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtWidgets import QApplication


class EvidenceTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.case = Case.create(self.tmp.name, "Test", "QA")
        self.addCleanup(self.case.close_connection)
        self.proc = dict(type="Running processes snapshot", category="Live snapshots", computer="HOST", Id=42,
                         ProcessName="notepad", timestamp="2026-01-01T10:06:00Z", StartTimeUtc="2026-01-01T10:01:00Z")
        self.security = dict(event_id=4688, Channel="Security", Computer="host", NewProcessId="0x2a",
                             NewProcessName=r"C:\Windows\notepad.exe", timestamp="2026-01-01T10:01:01Z")
        self.sysmon = dict(event_id=1, provider="Microsoft-Windows-Sysmon", computer="host", ProcessId=42,
                           Image="NOTEPAD.EXE", UtcTime="2026-01-01 10:01:00.123")

    def ingest(self, name, rows):
        file = Path(self.tmp.name) / (name + ".json")
        file.write_text(json.dumps(rows))
        sid = self.case.add_source("file", name, str(file))
        ingest_source(self.case,sid)
        run_modules(self.case,EvidenceReader(),sid)

    def check(self):
        return supporting_events(self.case, {"details": json.dumps(self.proc)})

    def test_reuse_and_ui(self):
        self.ingest("earlier", [dict(self.proc,Id=3,timestamp="2026-01-01T10:00:00Z")])
        self.ingest("later", [self.proc])
        self.ingest("logs", [self.security,self.sysmon,dict(self.security,timestamp="2026-01-01T09:00:00Z"),
                             dict(self.security,Computer="OTHER"),dict(self.sysmon,provider="Other"),
                             dict(self.security,NewProcessId="0x10",ProcessId=42)])
        _, matches = self.check()
        self.assertEqual([m[0] for m in matches], ["Corroborates","Corroborates","Excluded"])
        self.assertIn("PID reuse",matches[-1][-1])
        app = QApplication.instance() or QApplication([])
        page = SnapshotPage()
        page.set_case(self.case)
        page.table.selectRow(0)
        self.assertTrue(page.support.isEnabled())
        inspected = []
        page.inspect.connect(inspected.append)
        def inspect_dialog(dialog):
            tab = dialog.findChild(QTabWidget)
            self.assertEqual(tab.tabText(0),"After")
            view = tab.widget(0)
            self.assertIn("Sysmon 1",view.toPlainText())
            from PySide6.QtCore import QUrl
            view.anchorClicked.emit(QUrl(str(matches[0][1])))
        with patch.object(QDialog,"exec",inspect_dialog):
            page.support.click()
        self.assertEqual(inspected,[matches[0][1]])
        self.assertIsNotNone(self.case.get_artifact(inspected[0]))
        self.proc.pop("StartTimeUtc")
        self.assertTrue(all(m[0]=="Candidate" for m in self.check()[1]))

    def test_missing_logs(self):
        summary, results = self.check()
        self.assertIn("No parsed",summary)
        self.assertEqual(results,[])
        self.ingest("other-pid", [dict(self.security,NewProcessId="0x99")])
        self.assertIn("No matching PID",self.check()[0])

    def test_rapid_reuse(self):
        self.ingest("close-starts", [self.security,dict(self.security,timestamp="2026-01-01T10:01:02Z")])
        self.assertEqual([m[0] for m in self.check()[1]], ["Candidate","Candidate"])
