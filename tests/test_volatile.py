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
        def fake_imager(args, cancel, **kwargs):
            Path(args[1]).write_bytes(fixture.read_bytes())
            return 0, b""
        with patch("artifactiq.forensics.volatile.run_command", side_effect=fake_imager):
            self.acquire(RAM_CAPTURE, fixture)
        expected = hashlib.sha256(fixture.read_bytes()).hexdigest()
        for r in self.case.rows("SELECT sha256 FROM files WHERE is_dir=0"):
            self.assertEqual(r["sha256"], expected)
        self.assertEqual(len(self.case.list_sources()), 2)

    def test_interrupted_capture(self):
        fixture = self.root / "simulated.exe"
        fixture.touch()
        def interrupt(args, cancel, **kwargs):
            Path(args[1]).write_bytes(b"incomplete")
            raise Cancelled()
        with patch("artifactiq.forensics.volatile.run_command", side_effect=interrupt), self.assertRaises(Cancelled):
            self.acquire(RAM_CAPTURE, fixture)
        self.assertFalse(list(self.root.rglob("*.partial")))
        self.assertFalse(self.case.list_sources())
        self.assertEqual(json.loads(next(self.root.rglob("manifest.json")).read_text())[0]["status"], "cancelled")

    def test_mini_completion(self):
        # Exercise Windows subprocess handling with a harmless stand-in.
        from artifactiq.forensics.volatile import run_command
        script = ("import sys,pathlib; pathlib.Path(sys.argv[1]).write_bytes(b'a'*4096); "
                  "print('copy_memory\\n - start: 0x0\\n - end: 0x1000'); "
                  "print('98% 0xF00 ..xxx.' + '.'*2000); "
                  "print('The system time is: 13:49:10\\nDriver Unloaded.'); sys.exit(1)")
        def simulate(args, cancel, **kwargs):
            return run_command([sys.executable, "-c", script, args[1]], cancel, **kwargs)
        with patch("artifactiq.forensics.volatile.run_command", side_effect=simulate):
            self.acquire(RAM_CAPTURE, sys.executable)
        item = json.loads(next(self.root.rglob("manifest.json")).read_text())[0]
        self.assertEqual(item["expected_size_bytes"], 4096)
        self.assertEqual(item["collector_exit_code"], 1)
        self.assertIn("unreadable", item["warning"])
        self.assertEqual(item["sha256"], hashlib.sha256(b'a'*4096).hexdigest())
        with self.assertRaises(OSError):
            run_command([sys.executable, "-c", "import sys; sys.exit(1)"], lambda: False)

    def test_invalid_images(self):
        log = b"copy_memory\n - end: 0x1000\nThe system time is: 13:49:10\nDriver Unloaded."
        for code, size, output in [(1, 32, log), (0, 32, log), (1, 4096, b"Driver Unloaded."),
                                   (1, 4096, log + b"\nWriteFile failed"), (2, 4096, log),
                                   (1, 0, log), (1, 4096, log[:-16])]:
            def simulate(args, cancel, **kwargs):
                Path(args[1]).write_bytes(b'a' * size)
                return code, output
            with self.subTest(code=code, size=size, log=output), patch(
                    "artifactiq.forensics.volatile.run_command", side_effect=simulate), self.assertRaises(OSError):
                self.acquire(RAM_CAPTURE, sys.executable)
        self.assertFalse(list(self.root.rglob("*.partial")))
        self.assertFalse(self.case.list_sources())


if __name__ == "__main__":
    unittest.main()
