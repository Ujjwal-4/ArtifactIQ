"""Registry snapshot tests use synthetic keys and never require elevation."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from artifactiq.core.case import Case
from artifactiq.forensics.acquisition import acquire, acquisition_issues, verify_evidence
from artifactiq.forensics.fsimage import EvidenceReader, Cancelled
from artifactiq.forensics.live_registry import capture_registry
from artifactiq.forensics.modules import run_modules


@unittest.skipUnless(os.name == "nt", "Windows registry")
class RegistryTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.case = Case.create(tmp.name, "Test", "Examiner")
        self.addCleanup(self.case.close_connection)

    def acquire(self, scope="Registry"):
        return acquire(self.case, scope, lambda _: None, lambda: False)

    def test_partial_and_analysis(self):
        rows = [dict(type="Run key entry", category="Persistence", name="Example", command="Example.exe",
                     detail="Autorun: Example", timestamp="2026-12-01T10:00:00Z"),
                dict(type="Installed program", category="Installed Programs", name="Test")]
        with patch("artifactiq.forensics.live_registry.read_registry",
                   return_value=(rows, 2, [], ["Denied key"])):
            sid = self.acquire()
        root = Path(self.case.get_source(sid)["path"])
        manifest = json.loads((root.parent / "manifest.json").read_text(encoding="utf8"))
        self.assertIn("1 registry read errors", acquisition_issues(manifest)[0])
        self.assertEqual(run_modules(self.case, EvidenceReader(), sid), 2)
        self.assertEqual(self.case.scalar("SELECT COUNT(*) FROM artifacts WHERE module='Registry'"), 2)
        self.assertEqual(self.case.scalar("SELECT mitre_id FROM artifacts WHERE category='Persistence'"), "T1547.001")
        self.assertIn("1 recorded hashes matched", verify_evidence(self.case, lambda _: None, lambda: False))
        self.assertTrue(self.case.verify_custody()[0])

    def test_denied(self):
        with patch("winreg.OpenKey", side_effect=PermissionError("Access denied")):
            with self.assertRaisesRegex(OSError, "Access denied"):
                self.acquire()
        self.assertFalse(self.case.list_sources())

    def test_missing_keys(self):
        with patch("winreg.OpenKey", side_effect=FileNotFoundError()):
            with self.assertRaisesRegex(OSError, "No matching registry records"):
                self.acquire()
        self.assertFalse(self.case.list_sources())

    def test_cancelled(self):
        with self.assertRaises(Cancelled):
            capture_registry(self.root, False, lambda _: None, lambda: True)
        self.assertFalse(list(self.root.rglob("*.partial")))

    def test_usb_scope(self):
        with patch("artifactiq.forensics.live_registry.read_registry",
                   return_value=([dict(type="USB storage device", category="USB Devices")], 1, [], [])) as read:
            with patch("artifactiq.forensics.acquisition.candidates", return_value=[]):
                self.acquire("USB history")
            self.assertTrue(read.call_args.args[0])
