"""Exercise Windows export on offline fixtures only. Never export live user events."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from artifactiq.core.case import Case
from artifactiq.forensics.acquisition import acquire, acquisition_issues, verify_evidence
from artifactiq.forensics.event_reader import export_events
from artifactiq.forensics.fsimage import EvidenceReader
from artifactiq.forensics.ingest import ingest_source
from artifactiq.forensics.modules import run_modules


IMAGE = Path(__file__).resolve().parent / "images/evidence_win.img"


@unittest.skipUnless(os.name == "nt", "Windows Event Log API")
class AcquisitionTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.case = Case.create(self.root, "Temporary case", "QA")
        self.addCleanup(self.case.close_connection)

    def capture(self, scope, export):
        with patch("artifactiq.forensics.acquisition.export_events", side_effect=export):
            return acquire(self.case, scope, lambda _: None, lambda: False)

    def fixture(self):
        if not IMAGE.is_file():
            self.skipTest("Local Windows disk fixture required")
        sid = self.case.add_source("image", "Fixture", str(IMAGE), IMAGE.stat().st_size)
        ingest_source(self.case, sid, False)
        source = self.case.get_source(sid)
        logs = {}
        for row in self.case.rows("SELECT * FROM files WHERE lower(ext)='evtx'"):
            target = self.root / row["name"]
            target.write_bytes(b"".join(EvidenceReader().iter_chunks(source, row)))
            logs[target.stem] = target
        return logs

    def manifest(self):
        path, = (self.case.folder / "acquisitions").glob("*/manifest.json")
        return json.loads(path.read_text(encoding="utf8"))

    def test_denied_no_new_source(self):
        def denied(channel, dest, query):
            dest.write_bytes(b"incomplete")
            raise PermissionError("denied")
        with self.assertRaisesRegex(OSError, "Security: Access denied"):
            self.capture("Login activity", denied)
        self.assertEqual(self.case.list_sources(), [])
        self.assertFalse(list(self.case.folder.rglob("*.evtx")))
        self.assertEqual(self.manifest()[0]["status"], "unavailable")

    def test_sysmon_only_and_combined_collection(self):
        from contextlib import nullcontext
        channel = "Microsoft-Windows-Sysmon/Operational"
        calls = []
        def export(name, dest, query):
            calls.append((name, query))
            dest.write_bytes(b"fixture")
        with patch("artifactiq.forensics.acquisition.native_events",
                   side_effect=lambda *a: nullcontext((1, ()))):
            sid = self.capture("Sysmon logs", export)
            self.assertEqual(calls, [(channel, "*")])
            self.assertIn("Sysmon logs", self.case.get_source(sid)["name"])
            record, = self.manifest()
            self.assertEqual(record["source"], channel)
            self.assertEqual(record["status"], "acquired")
            self.assertIn("1 recorded hashes matched", verify_evidence(self.case, lambda _: None, lambda: False))
            calls.clear()
            with patch("artifactiq.forensics.acquisition.CAPABILITIES",
                       ("Windows event logs", "Sysmon logs", "Login activity")):
                self.capture("All supported sources", export)
            self.assertCountEqual(calls, [(name, "*") for name in
                ("Application", "System", "Security", "Microsoft-Windows-PowerShell/Operational", channel)])

    def test_missing_sysmon_channel(self):
        def missing(*args):
            err = OSError("Missing channel")
            err.winerror = 15007
            raise err
        with self.assertRaisesRegex(OSError, "could not find the Sysmon Operational channel"):
            self.capture("Sysmon logs", missing)
        self.assertEqual(self.manifest()[0]["status"], "unavailable")
        self.assertFalse(self.case.list_sources())

    def test_login_filter_and_hash(self):
        logs = self.fixture()
        def export(channel, dest, query):
            export_events(logs[channel], dest, query, offline=True)
        sid = self.capture("Login activity", export)
        total = run_modules(self.case, EvidenceReader(), sid)
        self.assertGreater(total, 0)
        self.assertEqual(total, self.manifest()[0]["records"])
        ids = {json.loads(r[0])["event_id"] for r in self.case.rows(
            "SELECT details FROM artifacts WHERE source_id=?", (sid,))}
        self.assertTrue(ids <= {"4624", "4625", "4634", "4647", "4648"})
        self.assertIn("4624", ids)
        self.assertIn("1 recorded hashes matched. 0 failed", verify_evidence(self.case, lambda _: None, lambda: False))
        self.assertTrue(self.case.verify_custody()[0])

    def test_partial_channels(self):
        logs = self.fixture()
        def export(channel, dest, query):
            if channel == "Security":
                raise PermissionError("denied")
            if channel not in logs:
                raise OSError("channel not installed")
            export_events(logs[channel], dest, query, offline=True)
        sid = self.capture("Windows event logs", export)
        records = self.manifest()
        self.assertEqual(len(records), 4)
        self.assertFalse(any("Sysmon" in r["source"] for r in records))
        self.assertTrue(any("Security: Access denied" in s for s in acquisition_issues(records)))
        self.assertEqual(self.case.get_source(sid)["status"], "ready")
        self.assertGreater(run_modules(self.case, EvidenceReader(), sid), 0)
        self.assertIn("0 failed", verify_evidence(self.case, lambda _: None, lambda: False))

    def test_empty_log_is_not_permission_denial(self):
        logs = self.fixture()
        def export(channel, dest, query):
            export_events(logs[channel], dest, "*[System[(EventID=1 and EventID=2)]]", offline=True)
        with self.assertRaisesRegex(OSError, "No matching events"):
            self.capture("Login activity", export)
        self.assertEqual(self.manifest()[0]["status"], "empty")
        self.assertFalse(list(self.case.folder.rglob("*.evtx")))
