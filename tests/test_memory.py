import os
import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication
from artifactiq.core.case import Case
from artifactiq.forensics.acquisition import acquire
from artifactiq.forensics.fsimage import Cancelled
from artifactiq.forensics.memory import PLUGINS, run_all_memory, images, load_result, run_memory
from artifactiq.forensics.volatile import RAM_IMPORT
from artifactiq.forensics.vol_plugins import Extension, discover, module
from artifactiq.ui.main_window import MainWindow


@unittest.skipUnless(os.name == "nt", "Windows memory workflow")
class MemoryTest(unittest.TestCase):
    def tearDown(self):
        from PySide6.QtCore import QEvent
        app = QApplication.instance()
        if app:
            app.sendPostedEvents(None, QEvent.DeferredDelete)

    def test_long_commands_and_paths(self):
        from types import SimpleNamespace
        from PySide6.QtCore import Qt
        from artifactiq.ui.memory import MemoryPage
        from artifactiq.ui.pages import ListingPage
        app = QApplication.instance() or QApplication([])
        page = MemoryPage(SimpleNamespace(settings=QSettings(str(self.root / "layout.ini"), QSettings.IniFormat)))
        page.reset_view()
        command = "C:\\Program Files\\" + "folder\\" * 60 + "demo.exe --test"
        page.show_rows([dict(Args=command, PID="12", Process="demo.exe"),
                        dict(Args="C:\\other.exe", PID="34", Process="other.exe")])
        page.resize(1240, 760)
        page.show()
        app.processEvents()
        self.assertFalse(page.table.wordWrap())
        self.assertEqual(page.value.toPlainText(), command)
        self.assertGreater(page.table.columnWidth(2), 700)
        self.assertIn(command, page.proxy.index(0, 2).data(Qt.ToolTipRole))
        page.resize(800, 640)
        page.search.setText("other.exe")
        app.processEvents()
        self.assertEqual(page.value.toPlainText(), "C:\\other.exe")
        page.search.setText("missing")
        self.assertTrue(page.preview.isHidden())
        page.close()
        page.deleteLater()
        files = ListingPage()
        files.model.set_rows([{"path": command}])
        self.assertIn(command, files.model.index(0, 1).data(Qt.ToolTipRole))
        self.assertFalse(files.view.wordWrap())
        files.close()
        files.deleteLater()

    def test_local_extension(self):
        source = self.root / "custom.py"
        source.write_bytes(b"# fixture")
        digest = hashlib.sha256(source.read_bytes()).hexdigest()
        name = module(digest) + ".Example"
        def cli(args, *extra, **kwargs):
            plugin_dir = Path(args[args.index("-p") + 1])
            self.assertEqual(list(plugin_dir.iterdir()), [plugin_dir / (module(digest) + ".py")])
            self.assertNotEqual(plugin_dir, self.root)
            self.assertIn("--offline", args)
            if "--help" in args:
                return f"Plugins:\n    {name}  Example\n    windows.info.Info\n".encode()
            self.assertEqual(args[-1], name)
            return b'[{"Count":5}]'
        with patch("artifactiq.forensics.vol_plugins.run_command", side_effect=cli):
            entry, = discover(str(self.tool), str(source), digest, lambda:False)
        with patch("artifactiq.forensics.memory.run_command", side_effect=cli) as run:
            self.assertEqual(load_result(self.case, self.analyze(entry))["plugin"], name)
            source.write_bytes(b"# changed")
            with self.assertRaisesRegex(ValueError, "changed"):
                self.analyze(entry)
            self.assertEqual(run.call_count, 1)
        self.assertTrue(self.case.verify_custody()[0])

    def test_extension_picker(self):
        from PySide6.QtCore import QTimer
        from PySide6.QtWidgets import QLineEdit
        app = QApplication.instance() or QApplication([])
        settings = QSettings(str(self.root / "plugins.ini"), QSettings.IniFormat)
        with patch("artifactiq.ui.main_window.QSettings", return_value=settings):
            w = MainWindow()
            w.load_case(self.case)
            entry = Extension("windows.modules.Modules")
            def choose():
                dialog = app.activeModalWidget()
                dialog.findChild(QLineEdit).setText("modules")
                dialog.accept()
            QTimer.singleShot(0, choose)
            w.memory.pick_plugin([Extension("windows.info.Info"), Extension("windows.dlllist.DllList"), entry], None)
            self.assertEqual(w.memory.plugin.currentData(), entry.name)
            w.memory.register_plugin(entry)
            self.assertEqual(w.memory.plugin.count(), 6)
            with patch("artifactiq.forensics.memory.run_command", return_value=b'[{"Count":2}]'):
                rid = self.analyze(entry)
            w.close()
            w.deleteLater()
            w = MainWindow()
            self.assertIn(entry.name, w.memory.extensions)
            w.memory.plugin.setCurrentIndex(5)
            w.memory.remove_plugin()
            self.assertEqual(w.memory.plugin.count(), 5)
            self.assertEqual(load_result(self.case, rid)["plugin"], entry.name)
            w.close()
            w.deleteLater()

    def test_extension_validation(self):
        for name in ("--help", "windows.test.Plugin --flag", "foo.Bar", "windows.abc;cmd"):
            with self.assertRaises(ValueError):
                Extension(name)
        with self.assertRaises(ValueError):
            self.analyze(Extension("windows.info.Info"))

    def test_verified_comparison_inputs(self):
        from artifactiq.forensics.discrepancy import analyze_saved
        def compare():
            return analyze_saved(self.case, self.item["id"], self.item["digest"])
        with self.assertRaisesRegex(ValueError, "Missing results"):
            compare()
        info = b'[{"Variable":"SystemTime","Value":"2026-12-15T14:10:00Z"}]'
        row = b'[{"PID":1,"Threads":1,"ImageFileName":"test","CreateTime":"2026-12-15T14:00:00Z","Offset(V)":1}]'
        with patch("artifactiq.forensics.memory.run_command", side_effect=[info,row,row,row,b"[]"]):
            self.batch()
        self.assertEqual(compare()["counts"], {"Consistent": 1})
        self.case.conn().execute("UPDATE memory_runs SET result_json='{}' WHERE id=1")
        with self.assertRaisesRegex(ValueError, "modified"):
            compare()
        self.case.conn().execute("UPDATE memory_runs SET image_sha256='different' WHERE id=1")
        with self.assertRaisesRegex(ValueError, "Missing results"):
            compare()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.case = Case.create(tmp.name, "Test", "QA")
        self.addCleanup(self.case.close_connection)
        fixture = self.root / "test.raw"
        fixture.write_bytes(bytes(1024 * 1024))
        self.sid = acquire(self.case, RAM_IMPORT, lambda _: None, lambda: False, fixture)
        self.item = images(self.case)[0]
        self.dump = Path(self.case.get_source(self.sid)["path"]) / self.item["name"]
        self.tool = self.root / "vol.exe"
        self.tool.touch()

    def analyze(self, plugin="windows.info.Info"):
        return run_memory(self.case, self.item["id"], plugin, str(self.tool),
                          "", lambda _: None, lambda: False)

    def batch(self):
        return run_all_memory(self.case, self.item["id"], str(self.tool), "", lambda _: None, lambda: False)

    def test_batch_verifies_once_and_keeps_successes(self):
        from artifactiq.forensics.ingest import hash_file
        outputs = [b"[]", OSError("plugin failed"), b"[]", b"invalid", b"[]"]
        with patch("artifactiq.forensics.memory.hash_file", wraps=hash_file) as hashes, \
                patch("artifactiq.forensics.memory.run_command", side_effect=outputs) as run:
            ids, failures = self.batch()
        plugins = list(PLUGINS.values())
        self.assertEqual([c.args[0][-1] for c in run.call_args_list], plugins)
        self.assertTrue(all("--offline" in c.args[0] for c in run.call_args_list))
        self.assertEqual(sum(c.args[0] == self.dump for c in hashes.call_args_list), 1)
        self.assertEqual(list(failures), plugins[1::2])
        self.assertEqual([load_result(self.case, i)["plugin"] for i in ids], plugins[::2])
        self.assertTrue(self.case.verify_custody()[0])

    def test_batch_cancel_and_baseline(self):
        with patch("artifactiq.forensics.memory.run_command", side_effect=[b"[]", Cancelled()]) as run:
            with self.assertRaises(Cancelled):
                self.batch()
            self.dump.write_bytes(b"modified")
            with self.assertRaisesRegex(ValueError, "baseline"):
                self.batch()
            self.assertEqual(run.call_count, 2)
        self.assertEqual(self.case.scalar("SELECT COUNT(*) FROM memory_runs"), 0)

    def test_persistence_and_dark_mode(self):
        app = QApplication.instance() or QApplication([])
        with patch("artifactiq.forensics.memory.run_command", return_value=b'[{"Name":"Test","__children":[{"Name":"child"}]}]') as run:
            run_id = self.analyze()
            self.assertIn("--offline", run.call_args.args[0])
            self.assertIn(str(self.dump), run.call_args.args[0])
        settings = QSettings(str(self.root / "theme.ini"), QSettings.IniFormat)
        with patch("artifactiq.ui.main_window.QSettings", return_value=settings):
            w = MainWindow()
            w.a_dark.trigger()
            self.assertTrue(app.property("darkMode"))
            w.close()
            w.deleteLater()
            w = MainWindow()
            self.assertTrue(w.a_dark.isChecked())
            w.load_case(self.case)
            w.a_memory.trigger()
            self.assertIs(w.pages.currentWidget(), w.memory)
            self.assertEqual(w.memory.proxy.rowCount(), 2)
            w.a_dark.trigger()
            self.assertFalse(app.property("darkMode"))
            w.close()
            w.deleteLater()
        self.assertTrue(self.case.verify_custody()[0])
        self.case.conn().execute("UPDATE memory_runs SET result_json='[]'")
        with self.assertRaises(ValueError):
            load_result(self.case, run_id)

    def test_missing_offline_symbols(self):
        guid = "91D0DC35E73ACA63040BE3D2B7C9940A"
        error = OSError(f"OfflineException: /symbols/ntkrnlmp.pdb/{guid}1/ntkrnlmp.pdb "
                        "plugins.NetScan.kernel.symbol_table_name")
        with patch("artifactiq.forensics.memory.run_command", side_effect=error) as run:
            with self.assertRaisesRegex(OSError, "matching Windows symbols") as caught:
                run_memory(self.case, self.item["id"], "windows.netscan.NetScan", str(self.tool),
                           str(self.root), lambda _: None, lambda: False)
        args = run.call_args.args[0]
        self.assertIn("--offline", args)
        self.assertEqual(args[args.index("--cache-path") + 1], run.call_args.kwargs["cwd"])
        self.assertEqual(args[args.index("-s") + 1], str(self.root.resolve()))
        self.assertIn(guid, str(caught.exception))
        self.assertEqual(self.case.scalar("SELECT COUNT(*) FROM memory_runs"), 0)

    def test_single_hash_and_read_sharing(self):
        from artifactiq.forensics.ingest import hash_file
        def reader(*args, **kwargs):
            with self.dump.open("rb") as f:
                self.assertEqual(f.read(1), b"\0")
            with self.assertRaises(PermissionError):
                self.dump.open("r+b").close()
            with self.assertRaises(PermissionError):
                self.dump.rename(self.root / "moved.raw")
            return b"[]"
        with patch("artifactiq.forensics.memory.hash_file", wraps=hash_file) as hashes, \
                patch("artifactiq.forensics.memory.run_command", side_effect=reader):
            self.analyze()
        self.assertEqual(sum(call.args[0] == self.dump for call in hashes.call_args_list), 1)
        with self.dump.open("r+b"), self.assertRaisesRegex(OSError, "open for writing"):
            self.analyze()

    def test_change_during_run(self):
        from contextlib import nullcontext
        def alter(*args, **kwargs):
            self.dump.write_bytes(b"modified")
            return b"[]"
        with patch("artifactiq.forensics.memory._protect_image", return_value=nullcontext(False)), \
                patch("artifactiq.forensics.memory.run_command", side_effect=alter) as run:
            with self.assertRaisesRegex(ValueError, "changed during"):
                self.analyze()
            with self.assertRaisesRegex(ValueError, "baseline"):
                self.analyze()
            self.assertEqual(run.call_count, 1)
        self.assertEqual(self.case.scalar("SELECT COUNT(*) FROM memory_runs"), 0)

    def test_cancel_and_invalid_results(self):
        with patch("artifactiq.forensics.memory.run_command", side_effect=Cancelled):
            with self.assertRaises(Cancelled):
                self.analyze()
        with patch("artifactiq.forensics.memory.run_command", return_value=b'{"wrong":"format"}'):
            with self.assertRaises(ValueError):
                self.analyze()
        self.assertEqual(self.case.scalar("SELECT COUNT(*) FROM memory_runs"), 0)

    def test_optional_real_cli_rejects_invalid_image(self):
        exe = Path(".venv/Scripts/vol.exe").resolve()
        if not exe.exists():
            self.skipTest("Optional Volatility CLI not installed")
        self.tool = exe
        with patch.dict(os.environ, APPDATA=str(self.root)):
            with self.assertRaisesRegex(OSError, "Volatility could not analyze") as caught:
                self.analyze()
        self.assertIn("requirement", str(caught.exception).lower())
        self.assertEqual(self.case.scalar("SELECT COUNT(*) FROM memory_runs"), 0)
