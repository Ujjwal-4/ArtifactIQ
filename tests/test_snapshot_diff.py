import unittest
from artifactiq.forensics.snapshot_diff import compare


class SnapshotComparisonTest(unittest.TestCase):
    def diff(self, scope, old, new):
        def capture(t, rows):
            return dict(scope=scope, time=t, host="test", rows=list(enumerate(rows, t * 10)))
        return compare(capture(1, old), capture(2, new))

    def test_process_reuse_and_legacy(self):
        row = dict(Id=12, StartTimeUtc="a", ProcessName="example", WorkingSet64=100)
        result = self.diff("Running processes", [row], [dict(row, StartTimeUtc="b")])
        self.assertEqual({r[0] for r in result}, {"Appeared", "Disappeared"})
        legacy = self.diff("Running processes", [dict(row, StartTimeUtc=None)], [row])
        self.assertEqual([r[0] for r in legacy], ["Uncertain"])
        self.assertEqual(legacy[0][3:], (10, 20))
        missing = dict(row, StartTimeUtc=None)
        self.assertEqual(self.diff("Running processes", [], [missing])[0][0], "Appeared")
        self.assertEqual(self.diff("Running processes", [missing], [])[0][0], "Disappeared")
        self.assertEqual(self.diff("Running processes", [row], [row]), [])

    def test_services_and_connections(self):
        svc = dict(Name="Example", State="Running")
        change, = self.diff("Services", [svc], [dict(svc, State="Stopped")])
        self.assertEqual(change[0], "Changed")
        self.assertEqual(change[3:], (10, 20))
        tcp = dict(LocalAddress="::", LocalPort=80, RemoteAddress="::", RemotePort=0, OwningProcess=4)
        self.assertEqual(self.diff("TCP connections", [], [tcp])[0][0], "Appeared")
        self.assertEqual(self.diff("TCP connections", [tcp], [dict(tcp, OwningProcess=10)])[1][0], "Disappeared")
