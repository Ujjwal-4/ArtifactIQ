"""Exercise the real explanation transport against a loopback-only stub."""
import json
import os
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest.mock import patch

from artifactiq.forensics.explanation import explain_case, provider_url


class ExplanationTests(unittest.TestCase):
    def test_opt_in_and_request_boundary(self):
        calls = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                calls.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                if self.path.startswith("/redirect/"):
                    self.send_response(307)
                    self.send_header("Location", "/unexpected")
                    self.end_headers()
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"choices":[{"message":{"content":"Synthetic response"}}]}')

        server = HTTPServer(("127.0.0.1", 0), Handler)
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        url = f"http://127.0.0.1:{server.server_port}"
        analysis = dict(event_count=3, risk={"score": 0}, timeline=[{"host": "private-host"}],
                        findings=[dict(technique_id="T1059.001", basis="private-path"),
                                  dict(technique_id="private-id", event_ref="private-ref")],
                        next_steps=[dict(priority_score=3, title="private-title",
                                         next_step="private-user", technique_id="T1059")])
        with patch.dict(os.environ, ARTIFACTIQ_AI_BASE_URL=url, ARTIFACTIQ_AI_API_KEY="dummy",
                        ARTIFACTIQ_AI_MODEL="test", NO_PROXY="127.0.0.1", no_proxy="127.0.0.1"):
            explain_case("private-case", analysis)
            explain_case("private-case", analysis, use_remote="false")
            self.assertEqual(calls, [])
            result = explain_case("private-case", analysis, use_remote=True)
            self.assertEqual(result["remote_explanation"], "Synthetic response")
            self.assertNotIn("private", json.dumps(calls))
            summary = json.loads(calls[0]["messages"][1]["content"])
            self.assertEqual(summary, dict(events=3, score=0, findings=2,
                                            prediction_groups=0, technique_counts={"T1059.001": 1}))
            os.environ["ARTIFACTIQ_AI_BASE_URL"] = url + "/redirect"
            with self.assertRaisesRegex(RuntimeError, "307"):
                explain_case("private-case", analysis, use_remote=True)
            self.assertEqual(len(calls), 2)
            os.environ["ARTIFACTIQ_AI_BASE_URL"] = "http://remote.invalid"
            with self.assertRaises(ValueError):
                provider_url()
