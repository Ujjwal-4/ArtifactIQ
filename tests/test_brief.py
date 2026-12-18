import json
import tempfile
import unittest
from unittest.mock import patch
from artifactiq.core import brief
from artifactiq.core.brief_pdf import save_pdf
from artifactiq.core.case import Case
from artifactiq.forensics.investigation import analyze_events


def example(case):
    case.add_source("folder", "Synthetic Windows event logs", "private-source")
    case.update_source(1, status="ready")
    events = [dict(event_id=code, artifact_id=i+1, host="private-host", user="private-user",
                   ip="192.0.2.44", timestamp=f"2026-12-15T10:02:{i*6:02d}Z", detail="private-detail")
              for i, code in enumerate([4625]*5 + [4624, 1102])]
    return brief.prepare(case, analyze_events(events))


class BriefTest(unittest.TestCase):
    @patch("artifactiq.core.brief.http.client.HTTPSConnection")
    def test_model_check_and_connection_retry(self, connect):
        conn = connect.return_value
        conn.connect.side_effect = [ConnectionResetError(), None]
        response = conn.getresponse.return_value
        response.status = 200
        response.read.return_value = json.dumps({"models": [
            {"name": "models/gemini-test", "supportedGenerationMethods": ["generateContent"]},
            {"name": "models/gemini-other", "supportedGenerationMethods": ["embedContent"]}]}).encode()
        self.assertEqual(brief.gemini_models("dummy"), ["gemini-test"])
        self.assertEqual(conn.connect.call_count, 2)
        conn.request.assert_called_once_with("GET", "/v1beta/models?pageSize=1000",
                                             headers={"x-goog-api-key": "dummy"})

    @patch("artifactiq.core.brief.http.client.HTTPSConnection")
    def test_timeout_after_submission(self, connect):
        conn = connect.return_value
        conn.getresponse.side_effect = TimeoutError("secret")
        with self.assertRaisesRegex(RuntimeError, "timed out") as error:
            brief.generate(brief.payload({}, brief.GEMINI_MODEL), "secret", "Gemini")
        self.assertNotIn("secret", str(error.exception))
        self.assertEqual(conn.request.call_count, 1)

    @patch("artifactiq.core.brief.http.client.HTTPSConnection")
    def test_blocked_connection(self, connect):
        connect.return_value.connect.side_effect = PermissionError()
        with self.assertRaisesRegex(RuntimeError, "Windows blocked"):
            brief.gemini_models("dummy")
        connect.return_value.request.assert_not_called()

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.case = Case.create(tmp.name, "private-name", "private-examiner")
        self.addCleanup(self.case.close_connection)
        self.facts = example(self.case)

    @patch("artifactiq.core.brief.http.client.HTTPSConnection")
    def test_request(self, connect):
        payload = brief.payload(self.facts["aggregate"], brief.MODEL)
        self.assertFalse(payload["store"])
        self.assertNotIn("private", json.dumps(payload))
        self.assertNotIn("192.0.2", json.dumps(payload))
        response = connect.return_value.getresponse.return_value
        response.status = 200
        draft = brief.local_sections(self.facts)
        response.read.return_value = json.dumps(dict(status="completed", output=[
            dict(type="message", content=[dict(type="output_text", text=json.dumps(draft))])])).encode()
        self.assertEqual(brief.generate(payload, "fake-key"), draft)
        self.assertEqual(connect.call_args.args[0], "api.openai.com")
        self.assertEqual(connect.return_value.request.call_args.args[1], "/v1/responses")
        body = json.loads(connect.return_value.request.call_args.args[2])
        self.assertEqual(body["input"], payload["input"])
        self.assertNotIn("private", json.dumps(body))
        response.read.return_value = b'{}'
        with self.assertRaisesRegex(RuntimeError, "incomplete"):
            brief.generate(payload, "fake-key")
        response.status = 401
        with self.assertRaisesRegex(RuntimeError, "401"):
            brief.generate(payload, "fake-key")

    @patch("artifactiq.core.brief.http.client.HTTPSConnection")
    def test_gemini(self, connect):
        request = brief.payload(self.facts["aggregate"], brief.GEMINI_MODEL)
        response = connect.return_value.getresponse.return_value
        response.status = 200
        draft = brief.local_sections(self.facts)
        candidate = dict(finishReason="STOP", content=dict(parts=[dict(text=json.dumps(draft))]))
        def frame(items):
            return b"data: " + json.dumps(dict(candidates=items)).encode() + b"\n"

        text = json.dumps(draft)
        first = frame([dict(content=dict(parts=[dict(text=text[:31])]))])
        last = frame([dict(candidate, content=dict(parts=[dict(text=text[31:])]))])
        response.readline.side_effect = [first, b"\n", last, b""]
        self.assertEqual(brief.generate(request, "fake-key", "Gemini"), draft)
        self.assertEqual(connect.call_args.args[0], "generativelanguage.googleapis.com")
        _, path, data, headers = connect.return_value.request.call_args.args
        self.assertEqual(path, f"/v1beta/models/{brief.GEMINI_MODEL}:streamGenerateContent?alt=sse")
        self.assertEqual(headers["x-goog-api-key"], "fake-key")
        self.assertNotIn(b"fake-key", data)
        self.assertNotIn(b"private", data)
        self.assertEqual(json.loads(data)["contents"][0]["parts"][0]["text"], request["input"])
        response.readline.side_effect = [first, TimeoutError()]
        with self.assertRaisesRegex(RuntimeError, "timed out"):
            brief.generate(request, "fake-key", "Gemini")
        self.assertEqual(connect.return_value.request.call_count, 2)
        response.readline.side_effect = [first, b""]
        with self.assertRaisesRegex(RuntimeError, "incomplete"):
            brief.generate(request, "fake-key", "Gemini")
        for value in ([], [dict(candidate, finishReason="MAX_TOKENS")],
                      [dict(candidate, content=dict(parts=[dict(text="{}")]))]):
            response.readline.side_effect = [frame(value), b""]
            with self.assertRaisesRegex(RuntimeError, "incomplete"):
                brief.generate(request, "fake-key", "Gemini")
        response.status = 429
        with self.assertRaisesRegex(RuntimeError, "quota"):
            brief.generate(request, "fake-key", "Gemini")

    def test_report(self):
        draft = brief.local_sections(self.facts)
        draft["impact"] = "<test> & " + "long text " * 150
        path = self.case.folder / "assessment.pdf"
        save_pdf(self.case, self.facts, draft, "Local template", path)
        self.assertTrue(path.read_bytes().startswith(b"%PDF"))
        self.assertTrue(self.case.verify_custody()[0])
        with self.assertRaises(ValueError):
            save_pdf(self.case, self.facts, draft, "Local template", self.case.db_path)
