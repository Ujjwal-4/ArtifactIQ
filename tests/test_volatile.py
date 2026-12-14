import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from artifactiq.core.case import Case
from artifactiq.forensics.acquisition import acquire, verify_evidence
from artifactiq.forensics.fsimage import Cancelled, EvidenceReader
from artifactiq.forensics.modules import run_modules
from artifactiq.forensics.volatile import RAM_CAPTURE, RAM_IMPORT, SNAPSHOTS


@unittest.skipUnless(os.name == "nt", "Windows acquisition")
class VolatileTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.case = Case.create(self.root, "QA", "QA")
        self.addCleanup(self.case.close_connection)

    def acquire(self, scope, selected=None):
        return acquire(self.case, scope, lambda _: None, lambda: False, selected)

    def test_snapshots(self):
        for scope, (_, key) in SNAPSHOTS.items():
            with patch("artifactiq.forensics.volatile.run_command", return_value=json.dumps([{key:"test"}]).encode()):
                sid = self.acquire(scope)
            self.assertEqual(run_modules(self.case, EvidenceReader(), sid), 1)
        self.assertIn("4 recorded hashes matched", verify_evidence(self.case, lambda _:None, lambda:False))
        self.assertTrue(self.case.verify_custody()[0])

    def test_memory(self):
        fixture = self.root / "sample.mem"
        fixture.write_bytes(b"synthetic memory image")
        self.acquire(RAM_IMPORT, fixture)
        def fake_imager(args, cancel):
            Path(args[1]).write_bytes(fixture.read_bytes())
        with patch("artifactiq.forensics.volatile.run_command", side_effect=fake_imager):
            self.acquire(RAM_CAPTURE, fixture)
        expected = hashlib.sha256(fixture.read_bytes()).hexdigest()
        for r in self.case.rows("SELECT sha256 FROM files WHERE is_dir=0"):
            self.assertEqual(r["sha256"], expected)
        self.assertEqual(len(self.case.list_sources()), 2)

    def test_interrupted_capture(self):
        fixture = self.root / "simulated.exe"
        fixture.touch()
        def interrupt(args, cancel):
            Path(args[1]).write_bytes(b"incomplete")
            raise Cancelled()
        with patch("artifactiq.forensics.volatile.run_command", side_effect=interrupt), self.assertRaises(Cancelled):
            self.acquire(RAM_CAPTURE, fixture)
        self.assertFalse(list(self.root.rglob("*.partial")))
        self.assertFalse(self.case.list_sources())
        self.assertEqual(json.loads(next(self.root.rglob("manifest.json")).read_text())[0]["status"], "cancelled")


if __name__ == "__main__":
    unittest.main()
