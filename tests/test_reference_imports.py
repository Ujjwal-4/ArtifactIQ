from pathlib import Path
import tempfile
import unittest

from artifactiq.core.case import Case
from artifactiq.core.reports import report_html, reviewed_branches
from artifactiq.forensics.fsimage import EvidenceReader
from artifactiq.forensics.ingest import ingest_source
from artifactiq.forensics.modules import run_modules
from artifactiq.forensics.investigation import analyze_case
from artifactiq.forensics.importers import correlations, export_time
from artifactiq.validation import validate


class ReferenceTests(unittest.TestCase):
    def test_fat_reference(self):
        result = validate()
        self.assertEqual(result["expected"], 35)
        self.assertTrue(result["passed"], result)

    def test_external(self):
        with tempfile.TemporaryDirectory() as root:
            case = Case.create(root, "Demo", "Tester")
            try:
                sid = case.add_source("folder", "Exports", str(Path(__file__).resolve().parents[1] / "examples/imports"))
                ingest_source(case, sid)
                for _ in range(2):
                    self.assertEqual(run_modules(case, EvidenceReader(), sid), 3)
                result = analyze_case(case)
                alert, = result["external_links"]
                self.assertEqual(alert["status"], "Matched")
                by_tool = {e["import_tool"]: e for e in result["timeline"]}
                self.assertEqual(alert["candidates"], [by_tool["EvtxECmd"]["phase4_id"]])
                self.assertIsNone(by_tool["Hayabusa"]["event_id"])
                self.assertFalse(by_tool["Hayabusa"]["attack_findings"])
                self.assertEqual(by_tool["Plaso"]["timestamp_utc"], "2026-01-17T09:00:00.000Z")
                self.assertEqual(case.scalar("SELECT count(*) FROM files WHERE sha256 IS NOT NULL"), 3)
                self.assertTrue(case.verify_custody()[0])
                reviewed_branches(case, result)
                self.assertIn("Hayabusa alerts", report_html(case, result, True))
                event = by_tool["EvtxECmd"]
                self.assertEqual(correlations(result["timeline"] + [event])[0]["status"], "Ambiguous")
                for change in (dict(host="other"), dict(timestamp_epoch=1), dict(record_id=""), dict(channel="System")):
                    self.assertEqual(correlations([by_tool["Hayabusa"], dict(event, **change)])[0]["status"], "Unverified")
            finally:
                case.close_connection()

    def test_time(self):
        self.assertFalse(export_time("2026-01-17 09:00:00"))
        self.assertIn("09:00:00", export_time("2026-01-17 14:30:00 +05:30"))
        self.assertEqual(export_time("1768640400000000", micros=True), "2026-01-17T09:00:00+00:00")

