import unittest

from artifactiq.forensics.investigation import analyze_events
from artifactiq.forensics.activity import LEVELS


class ActivityTest(unittest.TestCase):
    def test_duplicates(self):
        events = [dict(event_id=i, host="PC", user="test", ip="192.0.2.1",
                       timestamp="2026-01-01T10:00:00Z") for i in [4625, 4688, 4672, 5156, 4624]]
        self.assertEqual(analyze_events(events * 10)["risk"]["score"], 0)
        self.assertEqual(analyze_events([dict(event_id=7045)] * 12)["risk"]["score"], 20)

    def test_sequence(self):
        failures = [dict(event_id=4625, host="PC", user="test", ip="192.0.2.1",
                         timestamp=f"2026-01-01T10:00:0{i}Z") for i in range(5)]
        success = dict(failures[0], event_id=4624, timestamp="2026-01-01T10:00:10Z")
        self.assertEqual(analyze_events(failures)["risk"]["label"], LEVELS[1])
        result = analyze_events(failures * 2 + [success])
        self.assertEqual(result["risk"]["label"], LEVELS[2])
        self.assertEqual(len(result["timeline"][-1]["supporting_refs"]), 5)
        for change in (dict(host="other"), dict(user="other"), dict(timestamp=None),
                       dict(timestamp="2026-01-01T11:00:00Z")):
            self.assertEqual(analyze_events(failures + [dict(success, **change)])["risk"]["score"], 20)

    def test_independent_execution(self):
        alert = dict(type="malware_alert", verdict="malicious", provider="Test endpoint",
                     sha256="ab"*32, timestamp="2026-01-01T10:00:00Z", host="PC", file_id=2)
        execution = dict(event_id=1, provider="Microsoft-Windows-Sysmon", Image="test.exe",
                         Hashes="SHA256="+"AB"*32, timestamp="2026-01-01T10:01:00Z", host="pc", file_id=3)
        result = analyze_events([alert, execution])
        self.assertEqual(result["risk"]["label"], LEVELS[3])
        self.assertEqual(result["timeline"][0]["supporting_refs"], ("evt-2",))
        self.assertEqual(analyze_events([alert]*4)["risk"]["score"], 60)
        for change in (dict(file_id=2), dict(Hashes=""), dict(provider="Other"), dict(host="other"),
                       dict(timestamp=None), dict(timestamp="2026-01-01T10:06:00Z")):
            self.assertEqual(analyze_events([alert, dict(execution, **change)])["risk"]["score"], 60)


class PriorityDisplayTests(unittest.TestCase):
    def test_zero_with_investigation_leads(self):
        from artifactiq.forensics.activity import priority_label
        result = dict(risk=dict(score=0, label="Normal activity"), event_count=2,
                      findings=[{}] * 6, predictions=[{}])
        label = priority_label(result)
        self.assertIn("No elevated rules matched", label)
        self.assertIn("6 ATT&CK findings", label)
        self.assertIn("Activity predictions", label)
        self.assertNotIn("Normal activity", label)
        self.assertEqual(result["risk"]["score"], 0)
