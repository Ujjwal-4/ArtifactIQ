from contextlib import contextmanager
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication, QMessageBox, QFileDialog, QPushButton, QLabel

from artifactiq.core.case import Case
from artifactiq.forensics import live_monitor as live
from artifactiq.ui.main_window import MainWindow


def event(channel=live.SYSMON, code=1, **data):
    return dict(channel=channel, provider=channel.partition("/")[0], eid=str(code), data=data)


def xml(record):
    return f"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>25</EventID>
    <TimeCreated SystemTime="2026-12-18T14:00:00.000Z"/><EventRecordID>{record}</EventRecordID>
    <Channel>{live.SYSMON}</Channel><Computer>Demo</Computer></System>
    <EventData><Data Name="Image">sample.exe</Data>
    <Data Name="CommandLine">sensitive command</Data></EventData></Event>"""


class MonitorTests(unittest.TestCase):
    def test_signals(self):
        self.assertIn("Office", live.reason(event(Image="powershell.exe", ParentImage="WINWORD.EXE")))
        self.assertFalse(live.reason(event(Image="powershell.exe", ParentImage="explorer.exe")))
        self.assertFalse(live.reason(event(live.PS, 4104, Path="Utility.psd1",
                                           ScriptBlockText="CmdletsToExport = @('Invoke-Expression','Invoke-WebRequest')")))
        self.assertTrue(live.reason(event(live.PS, 4104, ScriptBlockText="iex (Invoke-WebRequest https://demo.invalid)")))
        self.assertTrue(live.reason(event(code=8, TargetImage=r"C:\Windows\System32\lsass.exe")))
        self.assertFalse(live.reason(event(code=8, TargetImage="demo.exe")))
        self.assertTrue(live.reason(event(live.DEFENDER, 1116)))
        security = event("Security", 4688, NewProcessName="pwsh.exe", CommandLine="pwsh -enc ABC")
        self.assertFalse(live.reason(security))
        security["provider"] = "Microsoft-Windows-Security-Auditing"
        self.assertTrue(live.reason(security))
        system = event("System", 7045, ImagePath=r"C:\Users\Public\demo.exe")
        system["provider"] = "Service Control Manager"
        self.assertTrue(live.reason(system))
        system["data"]["ImagePath"] = r"C:\Windows\system32\ordinary.exe"
        self.assertFalse(live.reason(system))

    def test_channel_ids_reset_and_backlog(self):
        @contextmanager
        def records(*args, **kwargs):
            yield 4, iter([xml(4), xml(4), xml(5), xml(6)])
        with patch.object(live, "native_events", records), patch.object(live, "edge", return_value=6), \
                patch.object(live, "LIMIT", 2):
            pos, alerts, count, status, pending = live.read_channel(live.SYSMON, 9, "", lambda: False)
            self.assertEqual((pos, count, pending), (5, 2, True))
            self.assertIn("reset", status)
            self.assertNotIn("sensitive", str(alerts))
            self.assertEqual(live.read_channel(live.SYSMON, pos, "", lambda: False)[0], 6)

    @unittest.skipUnless(os.name == "nt", "Windows channels")
    def test_partial_coverage(self):
        def read(channel, cursor, since, cancel):
            if channel == "Security":
                raise PermissionError("denied")
            return 12, [], 1, "", False
        with patch.object(live, "read_channel", read):
            pos, _, state, _ = live.poll({"Security": 3}, "", lambda: False)
        self.assertEqual(pos["Security"], 3)
        self.assertEqual(pos[live.SYSMON], 12)
        self.assertIn("denied", state["Security"])

    def test_recommendation_lifecycle(self):
        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as folder:
            settings = QSettings(str(Path(folder) / "settings.ini"), QSettings.IniFormat)
            with patch("artifactiq.ui.main_window.QSettings", return_value=settings):
                win = MainWindow()
            case = Case.create(folder, "Monitor", "Tester")
            win.load_case(case)
            win.a_monitor.trigger()
            page = win.monitor
            self.assertIs(win.pages.currentWidget(), page)
            self.assertFalse(page.timer.isActive())
            self.assertTrue(page.capture.isEnabled())
            with patch.object(win, "acquire_selected") as acquire:
                before = case.scalar("SELECT COUNT(*) FROM custody")
                page.test_alert.click()
                self.assertIn("Test alert", page.popup.windowTitle())
                next(b for b in page.popup.findChildren(QPushButton) if b.text() == "Simulate RAM capture").click()
                self.assertTrue(any("Test complete" == label.text() for label in page.popup.findChildren(QLabel)))
                page.popup.close()
                self.assertIsNone(page.popup)
                acquire.assert_not_called()
                self.assertEqual(case.scalar("SELECT COUNT(*) FROM custody"), before)
            alert = dict(channel=live.SYSMON, sha256="a"*64, event="25", record=11, host="Demo",
                         subject="demo.exe", reason="Tampering", utc="2026-12-18T14:00:00Z")
            result = ({live.SYSMON: 11}, [alert, alert], {live.SYSMON: "2 checked"}, False)
            with patch("artifactiq.ui.monitor.poll", return_value=result), \
                    patch.object(QMessageBox, "question", return_value=QMessageBox.No) as confirm, \
                    patch.object(QFileDialog, "getOpenFileName") as choose:
                page.toggle.click()
                token = page.token
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    app.processEvents()
                    if page.timer.isActive():
                        break
                    time.sleep(.02)
                self.assertTrue(page.timer.isActive())
                self.assertEqual(page.table.rowCount(), 1)
                self.assertIn("demo.exe", page.details.toPlainText())
                self.assertFalse(confirm.called)
                page.interval.setValue(60)
                self.assertEqual(page.timer.interval(), 3600000)
                self.assertIn("Live event alert", page.popup.windowTitle())
                next(b for b in page.popup.findChildren(QPushButton) if b.text() == "Acquire RAM…").click()
                confirm.assert_called_once()
                choose.assert_not_called()
                page.complete(token, result, "")
                self.assertIsNone(page.popup)
                self.assertEqual(len(live.history(case)), 1)
                self.assertTrue(case.verify_custody()[0])
                win.close_case()
                self.assertFalse(page.timer.isActive())
                self.assertTrue(token.is_set())
                page.complete(token, result, "")
                self.assertFalse(page.rows)
                win.load_case(case)
                self.assertEqual(len(page.rows), 1)
                self.assertFalse(page.timer.isActive())
                win.close()
            app.processEvents()
