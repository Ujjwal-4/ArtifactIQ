"""Synthetic matching controls. No case data or network requests needed."""
import os
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtWidgets import QApplication

from artifactiq.forensics.prediction import predict
from artifactiq.ui.investigation import GraphPage, PredictionPage
from artifactiq.ui.theme import apply_theme


def event(aid, seconds, kind, **fields):
    return dict(dict(artifact_id=aid, timestamp_epoch=seconds, timestamp_utc="Test time", type=kind,
                     source="Fixture", source_id=1, host="PC", detail=kind), **fields)


GUID = "{B9D9C87A-DB30-4442-8FA5-9DF02858F13E}"
PATH = r"C:\Users\Sam\Downloads\Setup.exe"


class PredictionTest(unittest.TestCase):
    def test_overlap_preserves_provenance_and_distinct_subjects(self):
        a = event(1, 1, "File download", verdict="suspicious", saved_to=PATH)
        other = dict(a, artifact_id=2, source_id=2)
        distinct = dict(a, artifact_id=3, saved_to=r"D:\Setup.exe")
        later = event(4, 2, "Process created", NewProcessName=PATH.upper())
        groups = predict([later, other, a, distinct, dict(a, artifact_id=5, saved_to="note.pdf")])
        self.assertEqual(len(groups), 2)
        self.assertEqual([x["trigger_id"] for x in groups[0]["links"]], [1, 2])
        self.assertEqual(groups[0]["matched"], 1)
        self.assertIsNone(groups[1]["match_id"])

    def test_path_time_host_hash_and_script_block_controls(self):
        a = event(1, 100, "File download", verdict="suspicious", saved_to=PATH, sha256="ab"*32)
        b = event(2, 3700, "Process created", NewProcessName=PATH, event_id=4688)
        self.assertEqual(predict([a, b])[0]["match_id"], 2)
        for fields in (dict(timestamp_epoch=100), dict(timestamp_epoch=99), dict(timestamp_epoch=3701),
                       dict(timestamp_epoch=None), dict(host="other"), dict(NewProcessName="setup.exe"),
                       dict(NewProcessName=r"D:\Setup.exe"), dict(Hashes="SHA256="+"cd"*32),
                       dict(type="PowerShell script block", event_id=4104)):
            with self.subTest(fields=fields):
                self.assertIsNone(predict([a, dict(b, **fields)])[0]["match_id"])
        valid = dict(b, artifact_id=3, SHA256="ab"*32)
        self.assertEqual(predict([a, dict(b, timestamp_epoch=125, sha256="cd"*32), valid])[0]["match_id"], 3)

    def test_unknown_host_scope(self):
        a = event(1, 5, "File download", verdict="suspicious", saved_to=PATH, host=None)
        b = event(2, 6, "Process created", process=PATH)
        self.assertIn("host unverified", predict([a, b])[0]["links"][0]["reason"])
        self.assertEqual(predict([a, b])[0]["match_id"], 2)
        self.assertIsNone(predict([a, dict(b, source_id=2)])[0]["match_id"])
        self.assertIsNone(predict([a, b, event(3, 1, "Logon", host="PC2")])[0]["match_id"])

    def test_logon_identity(self):
        a = event(1, 1, "Failed logon", user="sam", domain="corp", ip="192.0.2.1", LogonType="3")
        b = dict(a, artifact_id=2, type="Logon", timestamp_epoch=901)
        self.assertEqual(predict([a, b])[0]["match_id"], 2)
        for fields in (dict(user="other"), dict(domain="else"), dict(ip=None), dict(LogonType="10"),
                       dict(timestamp_epoch=902)):
            self.assertIsNone(predict([a, dict(b, **fields)])[0]["match_id"])

    def test_same_pid_and_name_without_guid_are_insufficient(self):
        a = event(1, 0, "process_created", process="pwsh.exe", CommandLine="pwsh -enc TEST", ProcessId=4, ProcessGuid=GUID)
        b = event(2, 20, "network_connection", process="pwsh.exe", ProcessId=4)
        c = event(3, 25, "service_installed")
        self.assertFalse(any(p["match_id"] for p in predict([a, b, c])))
        groups = predict([a, dict(b, ProcessGuid=GUID.lower()), dict(c, InitiatingProcessGuid=GUID)])
        self.assertEqual({c["match_id"] for c in groups[0]["checks"] if c["match_id"]}, {2, 3})
        self.assertFalse(any(p["match_id"] for p in predict([a, dict(b, ProcessGuid=GUID.replace("B9","A9"))])))

    def test_routine_downloads_and_execution_are_quiet(self):
        for path in (PATH, "Docker Desktop Installer.exe", "CiscoPacketTracer.exe", "tool.scr"):
            self.assertEqual(predict([event(1, 1, "File download", saved_to=path),
                                      event(2, 2, "Process created", Image=path)]), [])
        for exe in ("cmd.exe", "powershell.exe", "wscript.exe", "pwsh.exe", "installer.exe"):
            self.assertEqual(predict([event(1, 1, "Process created", Image=exe, ProcessGuid=GUID),
                                      event(2, 2, "network_connection", ProcessGuid=GUID)]), [])

    def test_suspicious_program(self):
        start = event(1, 0, "Process created", Image=PATH, verdict="malicious", ProcessGuid=GUID)
        def sysmon(i, code, **fields):
            return event(i, i, "Event", event_id=code, provider="Sysmon", ProcessGuid=GUID, **fields)
        follow = [sysmon(2, 22), sysmon(3, 3), sysmon(4, 11), sysmon(5, 1, ParentProcessGuid=GUID),
                  sysmon(6, 13, TargetObject=r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Demo")]
        group, = predict([start] + follow[::-1])
        self.assertEqual(group["matched"], 5)
        self.assertEqual(group["match_id"], 2)
        for bad in (dict(host="Other"), dict(ProcessGuid=None), dict(timestamp_epoch=901), dict(timestamp_epoch=0)):
            self.assertIsNone(predict([start, dict(follow[0], **bad)])[0]["match_id"])
        self.assertIsNone(predict([start, sysmon(2, 5), *follow])[0]["match_id"])

    def test_script_and_snapshot_without_process_identity(self):
        for e in [event(1, 0, "Event", event_id=4104, ScriptBlockText="PowerShell -enc TEST"),
                  event(1, 0, "Running processes snapshot", process="example.exe", verdict="suspicious"),
                  event(1, 0, "Process created", Image="cscript.exe", ParentImage="WINWORD.EXE")]:
            group, = predict([e])
            self.assertEqual(group["status"], "Insufficient data")
            self.assertEqual(len(group["checks"]), 5)

    def test_usb_needs_time_and_volume(self):
        a = event(1, 1, "USB device first installed", volume_id="A")
        b = event(2, 2, "File modified", volume_id="A")
        self.assertEqual(predict([a, b])[0]["match_id"], 2)
        self.assertIsNone(predict([a, dict(b, volume_id="B")])[0]["match_id"])
        self.assertEqual(predict([dict(a, timestamp_epoch=None), b])[0]["status"], "Insufficient data")


class SelectorTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        cls.app.setStyle("Fusion")
        apply_theme(cls.app)

    def test_graph_no_cutoff(self):
        page = GraphPage()
        page.set_result(dict(graph=dict(edges=[], nodes=[
            dict(id=f"event:artifact-{i}", label="Event", kind="event") for i in range(3000)])))
        page.show()
        page.pick.showPopup()
        self.app.processEvents()
        self.assertTrue(page.pick.view().verticalScrollBar().isVisible())
        self.assertLess(page.pick.view().height(), 400)
        page.pick.hidePopup()
        page.focus_node("event:artifact-2999")
        self.assertEqual(page.pick.currentData(), "event:artifact-2999")
        page.close()

    def test_mixed_outcomes_filter_and_inspection(self):
        page = PredictionPage()
        events = [event(1, 1, "File download", verdict="suspicious", saved_to=PATH),
                  event(2, 2, "Process created", process=PATH),
                  event(3, 3, "File download", verdict="suspicious", saved_to=PATH)]
        page.set_result(None, dict(timeline=events, predictions=predict(events)))
        self.assertEqual(page.groups.count(), 1)
        self.assertEqual(page.observation.count(), 2)
        inspected = []
        page.inspect.connect(inspected.append)
        page.match.click()
        page.status.setCurrentText("Unverified")
        page.trigger.click()
        self.assertEqual(inspected, [2, 3])
        self.assertFalse(page.match.isEnabled())
        page.search.setText("absent")
        self.assertEqual(page.groups.count(), 0)
        self.assertFalse(page.trigger.isEnabled())
        page.close()
