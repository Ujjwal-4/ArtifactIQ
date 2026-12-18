import tempfile
import unittest

from artifactiq.core.case import Case
from artifactiq.forensics.modules import _evtx_record


class InputSafetyTests(unittest.TestCase):
    def test_only_supported_source_columns(self):
        with tempfile.TemporaryDirectory() as folder:
            case = Case.create(folder, "Test", "Examiner")
            try:
                sid = case.add_source("file", "original", "fixture")
                case.update_source(sid, status="ready", sha256="a" * 64)
                for field in ("name", "path", "id", "name='x', status"):
                    with self.assertRaises(ValueError):
                        case.update_source(sid, status="failed", **{field: "new"})
                row = case.get_source(sid)
                self.assertEqual((row["name"], row["status"], row["sha256"]),
                                 ("original", "ready", "a" * 64))
            finally:
                case.close_connection()

    def test_evtx_rejects_dtd_and_preserves_control_byte_recovery(self):
        xml = ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
               '<System><EventID>4624</EventID></System>'
               '<EventData><Data Name="Test">value</Data></EventData></Event>')
        self.assertIsNotNone(_evtx_record(xml.replace("value", "a\x01b")))
        self.assertIsNone(_evtx_record("<!DOCTYPE Event>" + xml))
        self.assertIsNone(_evtx_record('<!DOCTYPE Event [<!ENTITY x "test">]>'
                                      + xml.replace("value", "&x;")))
