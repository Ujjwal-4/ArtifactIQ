from contextlib import contextmanager
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication, QFileDialog

from artifactiq.core.case import Case
from artifactiq.forensics.ingest import ingest_source
from artifactiq.forensics.live_monitor import history, SYSMON
from artifactiq.forensics.schedule import live_sigma
from artifactiq.ui.main_window import MainWindow

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"


class ScheduleTests(unittest.TestCase):
    def setUp(self):
        self.app = QApplication.instance() or QApplication([])
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        settings = QSettings(str(self.root / "app.ini"), QSettings.IniFormat)
        with patch("artifactiq.ui.main_window.QSettings", return_value=settings):
            self.win = MainWindow()
        self.addCleanup(self.win.close)
        self.case = Case.create(self.root, "Live", "Test")
        self.win.load_case(self.case)
        self.win.select_node("monitor")
        self.page = self.win.monitor
        self.s = self.page.schedules

    def add(self, file):
        sid = self.case.add_source("file", file.name, str(file), file.stat().st_size)
        ingest_source(self.case, sid)
        return sid

    def wait(self, condition):
        end = time.monotonic() + 15
        while not condition() and time.monotonic() < end:
            self.app.processEvents()
            time.sleep(.02)
        self.assertTrue(condition())

    def start(self):
        with patch("artifactiq.ui.monitor.poll", return_value=({}, [], {"System": "0 checked"}, False)):
            self.page.toggle.click()
            self.wait(lambda: self.page.timer.isActive())

    def test_preset_process_schedule_and_stop(self):
        self.assertEqual(self.page.interval.value(), 5)
        for i, expected in enumerate([1, 5, 15, 60]):
            self.page.apply_preset(i)
            self.assertEqual(self.page.interval.value(), expected)
        self.assertEqual([s.value() for s in self.s.minutes.values()], [15, 15, 60])
        with patch("artifactiq.ui.schedules.processes", side_effect=[("old", "baseline", []),
                                                                     ("next", "1 appeared", ["demo.exe"])]) as read:
            self.start()
            self.s.tick()
            self.s.tick()
            self.wait(lambda: self.s.previous == "old")
            self.assertEqual(read.call_count, 1)
            self.assertGreater(self.s.due["Processes"], time.monotonic() + 890)
            self.s.due["Processes"] = 0
            self.s.tick()
            self.wait(lambda: self.s.previous == "next")
            self.assertEqual(read.call_args.args[0], "old")
            self.assertIn("demo.exe", self.s.logs[0])
        self.win.close_case()
        self.assertIsNone(self.s.previous)
        self.assertFalse(self.s.timer.isActive())
        self.assertFalse(self.s.logs)

    def test_yara_new_only(self):
        self.s.options["Processes"].setChecked(False)
        self.add(EXAMPLES / "imports/plaso.jsonl")
        with patch.object(QFileDialog, "getOpenFileName", return_value=(str(EXAMPLES / "rules/demo.yar"), "")):
            self.s.choose("YARA files")
        self.start()
        source = self.add(EXAMPLES / "execution_checks.json")
        self.s.tick()
        self.assertFalse(self.case.scalar("SELECT COUNT(*) FROM rule_runs"))
        self.s.due["YARA files"] = 0
        self.s.tick()
        self.wait(lambda: self.s.job is None)
        self.assertIn("1 hit", self.s.logs[0])
        self.assertEqual(source, self.case.scalar("SELECT source_id FROM rule_runs"))
        self.s.due["YARA files"] = 0
        self.s.tick()
        self.assertEqual(self.case.scalar("SELECT COUNT(*) FROM rule_runs"), 1)

    @unittest.skipUnless(os.name == "nt", "Windows event channels")
    def test_sigma_alert_and_pin(self):
        rule = self.root / "office.yml"
        rule.write_text((EXAMPLES / "rules/office.yml").read_text().replace("medium", "high"))
        self.s.options["Processes"].setChecked(False)
        with patch.object(QFileDialog, "getOpenFileName", return_value=(str(rule), "")):
            self.s.choose("Sigma")
        self.start()
        @contextmanager
        def events(channel, *args, **kwargs):
            if channel != SYSMON:
                raise PermissionError("No access")
            yield 1, iter([f"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>1</EventID><EventRecordID>20</EventRecordID>
            <Channel>{SYSMON}</Channel><Computer>Training</Computer></System>
            <EventData><Data Name="Image">powershell.exe</Data><Data Name="ParentImage">winword.exe</Data>
            </EventData></Event>"""])
        with patch("artifactiq.forensics.live_monitor.edge", return_value=20), \
                patch("artifactiq.forensics.live_monitor.native_events", events):
            self.s.tick()
            self.wait(lambda: not self.s.job)
            self.assertIn("limited coverage", self.s.logs[0])
            self.assertIn("Office", history(self.case)[0]["reason"])
            self.s.due["Sigma"] = 0
            self.s.tick()
            self.wait(lambda: not self.s.job)
            self.assertEqual(len(history(self.case)), 1)
        rule.write_text("changed")
        with self.assertRaisesRegex(ValueError, "changed"):
            live_sigma(self.s.rules["Sigma"], {}, "", lambda: False)
