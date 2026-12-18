import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import QUrl
from PySide6.QtWidgets import QApplication
from artifactiq.core.case import Case
from artifactiq.forensics.fsimage import EvidenceReader
from artifactiq.forensics.ingest import ingest_source
from artifactiq.forensics.modules import run_modules
from artifactiq.forensics.investigation import analyze_case
from artifactiq.forensics.prediction import predict
from artifactiq.ui.investigation import PredictionPage


def ssh(i, ts, kind="SSH login success", **kwargs):
    return dict(dict(artifact_id=i, timestamp_epoch=ts, host="PC", source_id=1,
                     user="Sam", ip="192.0.2.1", session_id="X", type=kind), **kwargs)


class RemoteTests(unittest.TestCase):
    def test_failure_success_and_session(self):
        failed = ssh(1, 0, "SSH failed login")
        accepted = ssh(2, 900, "Event 4", user=None, provider="OpenSSH",
                       payload="Accepted publickey for Sam from 192.0.2.1 port 51010 ssh2")
        self.assertEqual(predict([failed, accepted])[0]["match_id"], 2)
        for change in [dict(host="else"), dict(ip="192.0.2.2"), dict(user="sam"), dict(ip=None),
                       dict(timestamp_epoch=0), dict(timestamp_epoch=901)]:
            self.assertFalse(any(p["match_id"] for p in predict([failed, dict(ssh(2, 1), **change)])))

    def test_boundaries(self):
        start, transfer = ssh(1, 0), ssh(2, 1800, "SSH file transfer")
        self.assertEqual(predict([transfer, start])[0]["match_id"], 2)
        for changes in [dict(session_id=None), dict(session_id="x"), dict(user="sam"), dict(host=None),
                        dict(host="other"), dict(ip="192.0.2.5"), dict(timestamp_epoch=1801),
                        dict(timestamp_epoch=0), dict(timestamp_epoch=None), dict(type="File modified")]:
            self.assertIsNone(predict([start, dict(transfer, **changes)])[0]["match_id"])
        self.assertIsNone(predict([start, transfer, ssh(3, 1800, "SSH logout")])[0]["match_id"])
        self.assertEqual(predict([ssh(1, 0, session_id=None), transfer])[0]["status"], "Insufficient data")
        rows = predict([start, ssh(3, 1700), transfer])[0]["links"]
        self.assertEqual({r["trigger_id"]: r["match_id"] for r in rows}, {1: None, 3: 2})

    def test_history_has_no_future_or_duplicate_votes(self):
        events = []
        for i in range(6):
            login = ssh(i*3+1, i*2000)
            events.extend([login, dict(login, artifact_id=i*3+2, source_id=2),
                           ssh(i*3+3, i*2000+1, "SSH file transfer")])
        links = predict(events + [ssh(20, 10010, session_id="Y")])[0]["links"]
        self.assertEqual(links[0]["history"], 0)
        self.assertEqual(links[-1]["history"], 5)
        self.assertEqual(links[-1]["checks"][0]["first"], 5)
        self.assertEqual(links[-1]["checks"][0]["title"], "File transfer")

    def test_network_logon(self):
        a = ssh(1, 0, "Logon", event_id=4624, LogonType=3, TargetLogonId="0x000a")
        b = ssh(2, 1, "Network share accessed", event_id=5140, SubjectLogonId="10")
        self.assertEqual(predict([a, b])[0]["match_id"], 2)
        for kw in [dict(SubjectLogonId="11"), dict(SubjectUserName="Other"), dict(provider="other")]:
            self.assertIsNone(predict([a, dict(b, **kw)])[0]["match_id"])

    def test_demo_import_and_ui(self):
        self.app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as tmp:
            case = Case.create(tmp, "Remote", "QA")
            try:
                path = Path(__file__).resolve().parents[1] / "examples/remote_sessions.json"
                sid = case.add_source("file", "Demo", str(path))
                ingest_source(case, sid)
                run_modules(case, EvidenceReader(), sid)
                result = analyze_case(case)
                groups = result["predictions"]
                self.assertEqual(next(g for g in groups if g["category"] == "RDP")["matched"], 3)
                page = PredictionPage()
                page.set_result(case, result)
                page.search.setText("authentication may succeed")
                page.detail.anchorClicked.emit(QUrl("session:next"))
                self.assertEqual(page.observation.currentData()["sid"], "lab-7")
                page.search.setText("lab-7")
                self.assertEqual(page.groups.count(), 1)
                self.assertIn("first in 3/5", page.detail.toPlainText())
                link = page.observation.currentData()
                matches = [c["match_id"] for c in link["checks"] if c["match_id"]]
                self.assertEqual(len(matches), 3)
                inspected = []
                page.inspect.connect(inspected.append)
                page.detail.anchorClicked.emit(QUrl(f"artifact:{matches[-1]}"))
                self.assertEqual(inspected, matches[-1:])
                page.close()
            finally:
                case.close_connection()
