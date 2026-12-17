import os
import unittest
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import QUrl
from PySide6.QtWidgets import QApplication
from artifactiq.forensics.investigation import analyze_events
from artifactiq.ui.investigation import BranchPage


class BranchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def test_record_selection_and_copies(self):
        base = dict(host="LAB", event_id=7045, provider="Service Control Manager", channel="System",
                    ServiceName="Helper", ImagePath="old.exe", record_id=9, source_id=1,
                    timestamp="2026-02-01T10:00:00Z", type="Service installed", detail="Helper")
        latest = dict(base, record_id=10, ImagePath="new.exe", timestamp="2026-02-01T11:00:00Z")
        rows = [base, latest, dict(latest, source_id=2), dict(base, ServiceName="Other", record_id=12)]
        result = analyze_events([dict(r, artifact_id=i+1) for i,r in enumerate(rows)])
        for b in result["next_steps"]:
            b.update(status="Open", needs_review=False, notes="")
        page = BranchPage()
        page.set_result(None, result)
        self.assertEqual(page.subject.count(), 2)
        self.assertEqual(page.refs.count(), 2)
        text = page.description.toPlainText()
        self.assertIn("new.exe", text)
        self.assertIn("Binary was old.exe", text)
        self.assertIn("artifact-3", text)
        self.assertNotIn("starts at 30", text)
        page.notes.setPlainText("keep")
        page.refs.setCurrentIndex(1)
        self.assertIn("Next recorded observation", page.description.toPlainText())
        selected = []
        page.inspect.connect(selected.append)
        page.inspect_button.click()
        page.refs.setCurrentIndex(0)
        page.description.anchorClicked.emit(QUrl("record:artifact-3"))
        self.assertEqual(selected,[1,3])
        page.search.setText("other")
        self.assertIn("Other", page.description.toPlainText())
        self.assertEqual(page.notes.toPlainText(), "keep")
        page.search.setText("absent")
        self.assertFalse(page.inspect_button.isEnabled())
        page.close()
        page.deleteLater()
        self.app.processEvents()
