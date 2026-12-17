import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import patch

from artifactiq.core.case import Case, CaseError
from artifactiq.forensics.fsimage import Cancelled, EvidenceReader
from artifactiq.forensics.ingest import ingest_source
from artifactiq.forensics.modules import EventProgress, run_modules, _evtx_record


XML = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
<System><EventID>4688</EventID><EventRecordID>12</EventRecordID>
<TimeCreated SystemTime="2026-01-01T12:00:00Z"/></System>
<EventData><Data Name="example">abc</Data></EventData></Event>"""


@contextmanager
def sample(path, cancel):
    yield 4, iter([XML] * 4)


class AnalysisProgressTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.case = Case.create(root, "demo", "Tester")
        self.addCleanup(self.case.close_connection)
        self.log = root / "Security.evtx"
        self.log.write_bytes(b"demo")
        self.sid = self.case.add_source("file", "test", str(self.log), 4)
        ingest_source(self.case, self.sid, False)
        self.updates = []

    def analyze(self, *readers, cancel=lambda: False):
        with patch("artifactiq.forensics.modules.readers", return_value=readers):
            return run_modules(self.case, EvidenceReader(), self.sid, self.updates.append, cancel)

    def test_counts_eta_and_reuse(self):
        with patch("artifactiq.forensics.modules.time.monotonic", side_effect=[0, 1, 2, 3, 4, 5]):
            self.assertEqual(self.analyze(sample), 4)
        events = [u for u in self.updates if isinstance(u, EventProgress)]
        self.assertEqual([u.percent for u in events], [0, 25, 50, 75, 100])
        for text in ["Security.evtx", "1 / 4", "3 remaining", "~0m 03s"]:
            self.assertIn(text, events[1].text())
        self.assertEqual(EventProgress("empty", 0, 0, 0).percent, 100)
        self.updates.clear()
        self.assertEqual(self.analyze(), 4)
        self.assertFalse(any(isinstance(u, EventProgress) for u in self.updates))
        self.log.write_bytes(b"edit")
        with self.assertRaisesRegex(CaseError, "SHA-256 mismatch"):
            self.analyze(sample)
        self.assertEqual(self.case.scalar("SELECT COUNT(*) FROM artifacts"), 4)

    def test_partial_reader_retries_without_duplicates(self):
        @contextmanager
        def partial(path, cancel):
            yield 2, iter([XML])
        self.assertEqual(self.analyze(partial, sample), 4)
        self.case.clear_artifacts(self.sid)
        self.assertEqual(self.analyze(partial), 0)
        self.assertFalse(self.case.cached_files(self.sid))
        self.assertEqual(self.analyze(sample), 4)
        with patch("artifactiq.forensics.modules.PARSER_VERSION", 99):
            self.updates.clear()
            with self.assertRaises(Cancelled):
                self.analyze(sample, cancel=lambda: any(isinstance(x, EventProgress) for x in self.updates))
        self.assertEqual(self.analyze(), 4)
        self.assertTrue(self.case.verify_custody()[0])

    def test_control_characters(self):
        row = _evtx_record(XML.replace("abc", "\x03"))
        self.assertEqual(row["data"]["example"], r"\x03")
