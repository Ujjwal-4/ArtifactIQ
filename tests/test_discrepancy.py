import unittest

from artifactiq.forensics.discrepancy import compare


INFO = [{"Variable": "SystemTime", "Value": "2026-12-15T14:10:00Z"},
        {"Variable": "NtSystemRoot", "Value": "C:\\Windows"}]
BASE = dict(PID=820, PPID=700, ImageFileName="services.exe", Threads=2, ExitTime=None,
            CreateTime="2026-12-15T11:00:00Z", **{"Offset(V)": 123})


def process(**kwargs):
    return {**BASE, "PID": 10, "PPID": 820, "ImageFileName": "svchost.exe",
            "Offset(V)": 456, "CreateTime": "2026-12-15T12:00:00Z", **kwargs}


class ComparisonTests(unittest.TestCase):
    def test_scan_only(self):
        for changes, level in [
            ({}, "Suspicious"), ({"Threads": 0}, "Review"),
            ({"ExitTime": "2026-12-15T13:00:00Z", "Threads": 0}, "Terminated"),
            ({"ExitTime": "2026-12-15T15:00:00Z", "Threads": 0}, "Review"),
            ({"CreateTime": None}, "Review"), ({"Offset(V)": None}, "Review"),
        ]:
            with self.subTest(changes=changes):
                report = compare(INFO, [BASE], [BASE], [BASE, process(**changes)], [])
                self.assertEqual(report["processes"][0]["Assessment"], level)
                self.assertTrue(report["processes"][0]["Why"])

    def test_reuse_and_network(self):
        old = process(Threads=0, ExitTime="2026-12-15T13:00:00Z")
        current = process(CreateTime="2026-12-15T14:00:00Z", **{"Offset(V)": 900})
        listed = [BASE, current]
        tree = [{**BASE, "__children": [current]}]
        endpoint = dict(PID=10, Owner="svchost.exe", Created="2026-12-15T14:02:00Z")
        net = [endpoint, dict(endpoint, Created=None), dict(endpoint, Owner="other.exe"),
               dict(endpoint, Created="2026-12-15T13:30:00Z")]
        report = compare(INFO, listed, tree, listed + [old], net)
        self.assertEqual(report["unlinked_endpoints"], 3)
        by_offset = {r["Offset(V)"]: r for r in report["processes"]}
        self.assertEqual(by_offset[456]["Assessment"], "Terminated")
        self.assertEqual(by_offset[456]["NetScan matches"], 0)
        self.assertEqual(by_offset[900]["NetScan matches"], 1)
        self.assertEqual(by_offset[900]["Parent"], "services.exe")

    def test_path_and_missing_inputs(self):
        rows = [process(Path=r"C:\Temp\svchost.exe")]
        self.assertEqual(compare(INFO, rows, rows, rows, [])["counts"], {"Suspicious": 1})
        with self.assertRaises(ValueError):
            compare(INFO, [], rows, rows, [])
