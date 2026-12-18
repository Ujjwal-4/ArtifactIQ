import json
import tempfile
import unittest
from pathlib import Path

from artifactiq.core.case import Case, GENESIS, _entry_hash
from artifactiq.core.custody import compare, protect, read_checkpoint, snapshot, write_checkpoint
from artifactiq.core.reports import export_report


class CustodyTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.case = Case.create(self.root, "Demo", "Examiner")
        self.addCleanup(self.case.close_connection)
        self.case.log("Review", "A|B")
        self.case.log("Completed")
        self.db = self.case.conn()
        self.cp = snapshot(self.case)

    def test_rewritten_history(self):
        self.db.execute("UPDATE custody SET details='changed' WHERE id=2")
        self.assertEqual(self.case.verify_custody(), (False, 2, 2))
        with self.assertRaises(ValueError):
            snapshot(self.case)
        prev = GENESIS
        for r in self.db.execute("SELECT * FROM custody ORDER BY id").fetchall():
            digest = _entry_hash(prev, r["ts"], r["actor"], r["action"], r["details"])
            self.db.execute("UPDATE custody SET prev_hash=?, entry_hash=? WHERE id=?", (prev, digest, r["id"]))
            prev = digest
        self.assertTrue(self.case.verify_custody()[0])
        with self.assertRaisesRegex(ValueError, "differs"):
            compare(self.case, self.cp)

    def test_deleted_tail_and_replacement(self):
        self.db.execute("DELETE FROM custody WHERE id=3")
        self.assertTrue(self.case.verify_custody()[0])
        with self.assertRaisesRegex(ValueError, "shorter"):
            compare(self.case, self.cp)
        self.case.log("Case opened")
        with self.assertRaisesRegex(ValueError, "differs"):
            compare(self.case, self.cp)

    def test_repartitioned_fields(self):
        self.db.execute("UPDATE custody SET action='Review|A', details='B' WHERE id=2")
        self.assertEqual(snapshot(self.case)["entry_hash"], self.cp["entry_hash"])
        with self.assertRaisesRegex(ValueError, "differs"):
            compare(self.case, self.cp)

    def test_extension_and_corruption_after_checkpoint(self):
        self.case.log("New evidence")
        self.assertEqual(compare(self.case, self.cp), 1)
        self.db.execute("UPDATE custody SET details='changed' WHERE id=4")
        with self.assertRaisesRegex(ValueError, "#4"):
            compare(self.case, self.cp)
        self.db.execute("DELETE FROM custody")
        self.assertFalse(self.case.verify_custody()[0])

    def test_authentication_and_downgrade(self):
        password = "temporary test passphrase"
        signed = protect(self.cp, password)
        path = self.root / "signed.json"
        write_checkpoint(path, signed)
        self.assertNotIn(password, path.read_text())
        self.assertEqual(compare(self.case, read_checkpoint(path), password), 0)
        with self.assertRaises(FileExistsError):
            write_checkpoint(path, self.cp)
        for cp, key in [(signed,None), (signed,"incorrect"), (self.cp,password),
                        (dict(signed, entry_count=1),password), (dict(self.cp,entry_count=True),None),
                        (dict(self.cp,entry_hash=""),None)]:
            with self.assertRaises(ValueError):
                compare(self.case, cp, key)

    def test_export_and_reopen(self):
        path = self.root / "manifest.json"
        side = export_report(self.case, {}, path, "manifest")
        self.assertEqual(read_checkpoint(path), self.cp)
        self.assertEqual(compare(self.case, read_checkpoint(side)), 0)
        reopened = Case.open(self.case.folder)
        self.addCleanup(reopened.close_connection)
        self.assertEqual(compare(reopened, read_checkpoint(side)), 1)
        second = export_report(reopened, {}, path, "manifest")
        self.assertNotEqual(side, second)
        self.assertEqual(compare(reopened, read_checkpoint(side)), 2)
        self.assertEqual(compare(reopened, read_checkpoint(second)), 0)
        self.assertEqual(json.loads(path.read_text())["custody_checkpoint"]["entry_count"], 5)
