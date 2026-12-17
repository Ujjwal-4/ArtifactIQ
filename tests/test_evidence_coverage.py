import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from artifactiq.forensics.prediction import predict, execution_signal
from artifactiq.forensics.modules import _add_event, _evtx_record
from artifactiq.forensics.acquisition import candidates
from artifactiq.forensics.authenticode import verify_signature
from artifactiq.forensics.fsimage import EvidenceReader

PATH = r"C:\Users\Demo\app.exe"
GUID = "33333333-1234-1234-1234-123456789abc"


def event(aid, ts, kind, **fields):
    return dict(artifact_id=aid, timestamp_epoch=ts, type=kind, host="Lab", **fields)


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.start = event(1, 100, "Process created", event_id=4688, NewProcessId="0x2a",
                           NewProcessName=PATH, verdict="suspicious")
        self.net = event(2, 103, "Network connection", ProcessId=42, Image=PATH.upper())

    def test_manifest_is_not_execution(self):
        text = "@{\nCmdletsToExport = @(\n'Invoke-WebRequest', 'Invoke-Expression'\n)\n}"
        script = event(1, 100, "Event", event_id=4104, ScriptBlockText=text, Path="module.psd1")
        self.assertIsNone(execution_signal(script))
        self.assertTrue(execution_signal(dict(script, ScriptBlockText=text+"\nInvoke-Expression (Invoke-WebRequest $url)")))
        self.assertTrue(execution_signal(dict(script, verdict="malicious")))

    def test_all_fallback_actions(self):
        child = event(3, 104, "Process created", event_id=4688, ProcessId="0x2a",
                      ParentProcessName=PATH, NewProcessId="0x35", NewProcessName="other.exe")
        dns = dict(self.net, artifact_id=4, type="DNS query")
        file = dict(self.net, artifact_id=5, type="file_created")
        change = event(6, 110, "Scheduled task created", InitiatingProcessId=42, InitiatingProcessImage=PATH)
        counts = {}
        group, = predict([self.start, self.net, child, dns, file, change], counts)
        self.assertEqual(group["matched"], 5)
        self.assertTrue(all(c["method"].startswith("PID") for c in group["checks"]))
        self.assertEqual(counts["fallback"], 1)  # child has a basename only
        self.assertTrue(all(c["linked"] == 1 for c in counts["actions"].values()))

    def test_reuse_exit_and_ambiguity(self):
        for boundary in [dict(self.start, artifact_id=3, timestamp_epoch=102, verdict=""),
                         event(3, 103, "Event", event_id=4689, ProcessId=42),
                         dict(self.start, artifact_id=3, NewProcessName=r"D:\app.exe", verdict="")]:
            self.assertFalse(predict([self.net, boundary, self.start])[0]["matched"])
        for changed in [dict(ProcessId=43), dict(Image="app.exe"), dict(Image=r"D:\app.exe"),
                        dict(host="Else"), dict(ProcessStartTimeUtc="1970-01-01T00:00:50Z"),
                        dict(timestamp_epoch=100), dict(timestamp_epoch=1001)]:
            self.assertFalse(predict([self.start, dict(self.net, **changed)])[0]["matched"])
        start = dict(self.start, ProcessGuid=GUID)
        self.assertFalse(predict([start, dict(self.net, ProcessGuid=GUID.replace("333", "444"))])[0]["matched"])
        self.assertEqual(predict([start, dict(self.net, ProcessGuid=GUID)])[0]["checks"][2]["method"], "Process GUID")

    def test_snapshot_requires_start(self):
        snap = event(1, 100, "Running processes snapshot", Id=42, Path=PATH, verdict="suspicious")
        self.assertEqual(predict([snap, self.net])[0]["status"], "Insufficient data")
        self.assertTrue(predict([dict(snap, StartTimeUtc="1970-01-01T00:01:00Z"), self.net])[0]["matched"])

    def test_sysmon_channel_and_parser(self):
        self.assertEqual([src.name for src, _ in candidates("Sysmon logs")],
                         ["Microsoft-Windows-Sysmon%4Operational.evtx"])
        self.assertFalse(any("Sysmon" in src.name for src, _ in candidates("Windows event logs")))
        for code, label in [(1,"process_created"),(3,"network_connection"),(5,"Process terminated"),
                            (11,"file_created"),(13,"Registry value set"),(22,"DNS query")]:
            xml = f'''<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System><Provider Name="Microsoft-Windows-Sysmon"/><EventID>{code}</EventID>
            <Computer>Lab</Computer><TimeCreated SystemTime="2026-01-01T10:00:00Z"/></System>
            <EventData><Data Name="ProcessGuid">{GUID}</Data><Data Name="Image">{PATH}</Data></EventData></Event>'''
            ctx = Mock()
            _add_event(ctx, dict(name="test.evtx"), _evtx_record(xml))
            args = ctx.add.call_args.args
            self.assertEqual(args[3], label)
            self.assertEqual(args[-1]["ProcessGuid"], GUID)

    @unittest.skipUnless(os.name == "nt", "Windows Authenticode")
    def test_unsigned_and_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/"unsigned.exe"
            p.write_bytes(b"MZ"+bytes(256))
            f = dict(ext="exe", size=p.stat().st_size, sha256=None)
            src = dict(kind="file", path=str(p), sha256=None)
            def check():
                return verify_signature(EvidenceReader(), src, f, lambda _:None, lambda:False)
            self.assertNotEqual(check()["Status"], "Valid")
            f["sha256"] = "ab"*32
            with self.assertRaisesRegex(ValueError, "baseline"):
                check()
