"""Separate local case facts from the aggregate report input."""
from collections import Counter
import http.client
import json
import re
import socket
import ssl
import time
import urllib.request
from urllib.parse import urlsplit
from datetime import datetime, timezone

from ..forensics.activity import priority_label
from ..forensics.memory import images
from ..forensics.rule_scan import load_scan
from ..forensics.discrepancy import analyze_saved


SECTIONS = {
    "summary": "Executive assessment",
    "impact": "Potential impact",
    "validation": "Validate the evidence",
    "precautions": "Preserve evidence and limit disruption",
    "containment": "Containment and remediation",
    "recovery": "Recovery and monitoring",
    "prevention": "Prevent recurrence",
    "limitations": "Uncertainty and alternative explanations",
}
MODEL = "gpt-4.1-mini"
GEMINI_MODEL = "gemini-3.1-flash-lite"


def prepare(case, result):
    risk = result["risk"]
    rules = Counter()
    examples = {}
    for event in result["timeline"]:
        if event["activity_level"]:
            rule = event["activity_rule"]
            rules[rule] += 1
            examples.setdefault(rule, event)
    techniques = Counter(f["technique_id"] for f in result["findings"]
                         if re.fullmatch(r"T\d{4}(?:\.\d{3})?", str(f["technique_id"])))
    memory = []
    for image in images(case):
        item = dict(digest=image["digest"], source=image["source_id"])
        try:
            report = analyze_saved(case, image["id"], image["digest"])
            item.update(counts=report["counts"], unlinked=report["unlinked_endpoints"],
                        runs=[r["id"] for r in report["runs"].values()], capture=report["capture_utc"])
        except ValueError:
            item["unavailable"] = True
        memory.append(item)
    ok, bad, checked = case.verify_custody()
    # Only application-generated categories, identifiers and totals cross the network.
    aggregate = dict(events=result["event_count"], undated=result["undated_event_count"],
                     triage_priority=risk["score"], activity=risk["counts"], rules=dict(rules),
                     technique_indicators=dict(techniques.most_common(12)),
                     branch_reviews=[(b["technique_id"], b.get("status", "Open")) for b in result["next_steps"]
                                     if re.fullmatch(r"T[0-9]{4}(?:\.[0-9]{3})?", str(b["technique_id"]))
                                     and b.get("status", "Open") in ("Open", "Dismissed", "Inconclusive", "Confirmed")],
                     prediction_groups=len(result.get("predictions", [])),
                     memory_counts=[m.get("counts") for m in memory], custody_chain_valid=ok)
    scans = []
    for row in case.rows("SELECT id FROM rule_runs ORDER BY id DESC LIMIT 10"):
        saved = load_scan(case, row["id"])
        scans.append({key: saved[key] for key in ("run", "engine", "source_id", "scanned", "skipped", "matches")})
    return dict(scans=scans, name=case.name, examiner=case.examiner, analyzed=result["generated_at"],
                created=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                scope=result["time_range"], sources=[dict(s) for s in case.list_sources()],
                examples=list(examples.values()), branches=result["next_steps"], memory=memory,
                custody=(ok, bad, checked), label=priority_label(result), aggregate=aggregate)


def local_sections(facts):
    a = facts["aggregate"]
    leads = ", ".join(a["rules"]) or "no elevated activity rules"
    return dict(
        summary=f"Review identified {leads}. Confirm the context with the system owner before escalating.",
        impact="If unauthorized activity is confirmed, assess which accounts, systems and records were accessible. "
               "The available counts alone cannot establish data loss, downtime or financial impact.",
        validation="Start with the evidence references in this report. Compare timestamps with independent host "
                   "and identity logs. Check maintenance approvals and record contradictory evidence.",
        precautions="Preserve original logs and volatile evidence before making changes. Work on verified copies. "
                    "Record who collected each item, when, and its SHA-256.",
        containment="If active misuse is verified, ask the incident lead to coordinate targeted isolation or "
                    "session revocation. Preserve evidence and assess service dependencies before remediation.",
        recovery="Restore affected services from validated backups if required. Test access and logging, "
                 "monitor for recurrence and obtain the system owner's sign-off.",
        prevention="Require multifactor authentication for privileged accounts, review access regularly and "
                   "centralize protected logs. Schedule restore tests and review alert coverage.",
        limitations="Routine administration can resemble malicious behavior. Missing records, clock differences "
                    "and overlapping acquisitions can affect conclusions.")


def payload(summary, model):
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,100}", model):
        raise ValueError("Enter a valid model ID.")
    schema = dict(type="object", properties={k: dict(type="string", description=v) for k, v in SECTIONS.items()},
                  required=list(SECTIONS), additionalProperties=False)
    return dict(model=model, store=False, max_output_tokens=2200,
                instructions="Draft a concise defensive forensic report for an examiner. Use only the supplied "
                "aggregates as data. Write plain text, 2-3 sentences per field. Tie actions to specific rule "
                "names or technique IDs present in the data. Distinguish observed signals, plausible benign "
                "causes and conditional impacts. Counts can overlap. Respect dismissed leads. A score is review "
                "priority only. Never infer confirmed compromise, data loss, attribution or safety. No invented "
                "facts or actions already taken. State evidence gaps. Prioritize steps with owners and timing. "
                "Preserve evidence and require authorization before disruptive action.",
                input=json.dumps(summary, indent=2, ensure_ascii=False),
                text={"format": dict(type="json_schema", name="case_brief", strict=True, schema=schema)})


GEMINI_HOST = "generativelanguage.googleapis.com"


def _connection(host):
    proxy = urllib.request.getproxies().get("https")
    if proxy and not urllib.request.proxy_bypass(host):
        address = urlsplit(proxy if "://" in proxy else "http://" + proxy)
        if address.scheme != "http" or not address.hostname or address.username is not None:
            raise RuntimeError("This proxy configuration requires network administrator assistance. "
                               "Use Local draft or an approved HTTP CONNECT proxy.")
        conn = http.client.HTTPSConnection(address.hostname, address.port or 80, timeout=20)
        conn.set_tunnel(host, 443)
        return conn
    return http.client.HTTPSConnection(host, timeout=20)


def _network_reason(exc):
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "Certificate verification failed. Check the system clock and trusted network certificates."
    if isinstance(exc, ssl.SSLError):
        return "TLS negotiation failed. Check the network proxy and certificate configuration."
    if isinstance(exc, socket.gaierror):
        return "DNS lookup failed. Check your network and DNS settings."
    if isinstance(exc, PermissionError):
        return "Windows blocked network access. Check application firewall permissions."
    if isinstance(exc, TimeoutError):
        return "The connection timed out."
    if isinstance(exc, (ConnectionError, http.client.RemoteDisconnected)):
        return "The remote host or a proxy closed or refused the connection."
    return f"Network error ({type(exc).__name__}, code {getattr(exc, 'errno', None)}). Check proxy settings."


def _stream(response, progress, cancel):
    parts = []
    size = 0
    while True:
        if cancel():
            raise RuntimeError("cancelled")
        line = response.readline(1_000_001)
        if not line:
            raise RuntimeError("Gemini stream incomplete. No partial report was saved.")
        size += len(line)
        if size > 1_000_000:
            raise RuntimeError("Gemini response exceeded the report size limit.")
        if not line.startswith(b"data:"):
            continue
        event = json.loads(line[5:])
        for candidate in event.get("candidates", [])[:1]:
            parts.extend(p for p in candidate.get("content", {}).get("parts", [])
                         if "text" in p and not p.get("thought"))
            progress(f"Receiving Gemini draft · {len(parts)} text fragments")
            if candidate.get("finishReason"):
                return {"candidates": [{"finishReason": candidate["finishReason"], "content": {"parts": parts}}]}
        if "error" in event or event.get("promptFeedback", {}).get("blockReason"):
            raise RuntimeError("Gemini declined or interrupted the draft. No partial report was saved.")


def _exchange(provider, host, path, auth, body=None, progress=lambda _: None, cancel=lambda: False):
    # Only retry connection setup. A submitted report can incur charges.
    for attempt in range(2):
        conn = _connection(host)
        try:
            conn.connect()
            break
        except (OSError, http.client.HTTPException) as exc:
            conn.close()
            if not attempt and isinstance(exc, (TimeoutError, ConnectionError, socket.gaierror)):
                time.sleep(0.4)
                continue
            raise RuntimeError(f"Cannot connect to {host}. {_network_reason(exc)} No request sent.") from None
    try:
        conn.sock.settimeout(180 if body is not None else 20)
        if cancel():
            raise RuntimeError("cancelled")
        if body is None:
            conn.request("GET", path, headers=auth)
        else:
            conn.request("POST", path, json.dumps(body).encode(), {**auth, "Content-Type": "application/json"})
        response = conn.getresponse()
        if response.status != 200:
            reason = {401: "Check the API key.", 429: "Check project quota or try again later.",
                      403: "Check API key restrictions, project permissions and regional availability.",
                      400: "Check the API key, model and structured output support.",
                      404: "Choose a model available to this key.",
                      503: "Provider busy. Try again later or select another model."}.get(
                          response.status, "Try again later or use Local draft.")
            if response.status in (400, 403) and b"API_KEY_INVALID" in response.read(16384):
                reason = "Invalid API key. Check the key and selected provider."
            raise RuntimeError(f"{provider} returned HTTP {response.status}. {reason}")
        if provider == "Gemini" and body is not None:
            return _stream(response, progress, cancel)
        return json.loads(response.read(1_000_000))
    except (OSError, http.client.HTTPException) as exc:
        note = " The provider may have received the request. It was not resent." if body is not None else ""
        raise RuntimeError(f"{provider} at {host}. {_network_reason(exc)}{note}") from None
    except ValueError:
        raise RuntimeError(f"{provider} returned invalid JSON. Check the network proxy or try again.") from None
    finally:
        conn.close()


def _check_key(key, provider):
    if not key or not key.isascii() or not key.isprintable() or any(c.isspace() for c in key):
        raise ValueError(f"Enter a valid {provider} API key.")


def gemini_models(key):
    _check_key(key, "Gemini")
    response = _exchange("Gemini", GEMINI_HOST, "/v1beta/models?pageSize=1000", {"x-goog-api-key": key})
    models = sorted({m["name"].removeprefix("models/") for m in response.get("models", [])
                     if re.fullmatch(r"models/gemini-[a-zA-Z0-9._-]{1,93}", m.get("name", ""))
                     and "generateContent" in m.get("supportedGenerationMethods", [])})
    if not models:
        raise RuntimeError("Google returned no Gemini models supporting generateContent for this key.")
    return models


def generate(request, key, provider="OpenAI", progress=lambda _: None, cancel=lambda: False):
    gemini = provider == "Gemini"
    if provider not in ("Gemini", "OpenAI"):
        raise ValueError("Unknown report provider.")
    _check_key(key, provider)
    if gemini:
        model = request["model"]
        if not re.fullmatch(r"gemini-[a-zA-Z0-9._-]{1,93}", model):
            raise ValueError("Enter a Gemini model ID starting with gemini-.")
        host = GEMINI_HOST
        path = f"/v1beta/models/{model}:streamGenerateContent?alt=sse"
        auth = {"x-goog-api-key": key}
        body = {
            "systemInstruction": {"parts": [{"text": request["instructions"]}]},
            "contents": [{"role": "user", "parts": [{"text": request["input"]}]}],
            "generationConfig": {"responseMimeType": "application/json", "maxOutputTokens": 8192,
                                 "responseJsonSchema": request["text"]["format"]["schema"]},
        }
        if re.fullmatch(r"gemini-3(?:\.\d+)?-flash(?:-lite)?", model):
            body["generationConfig"]["thinkingConfig"] = {"thinkingLevel": "minimal"}
    else:
        host, path = "api.openai.com", "/v1/responses"
        auth = {"Authorization": "Bearer " + key}
        body = request
    obj = _exchange(provider, host, path, auth, body, progress, cancel)
    try:
        if gemini:
            candidate = obj["candidates"][0]
            if candidate["finishReason"] != "STOP":
                raise ValueError()
            text = "".join(p["text"] for p in candidate["content"]["parts"]
                           if "text" in p and not p.get("thought"))
        else:
            if obj["status"] != "completed":
                raise ValueError()
            text = next(c["text"] for m in obj["output"] if m["type"] == "message"
                        for c in m["content"] if c["type"] == "output_text")
        sections = json.loads(text)
        if not isinstance(sections, dict) or sections.keys() != SECTIONS.keys() or not all(
                isinstance(v, str) and 0 < len(v.strip()) <= 2000 for v in sections.values()):
            raise ValueError()
        return sections
    except (ValueError, KeyError, IndexError, StopIteration, TypeError):
        raise RuntimeError("The draft was incomplete or declined. Review the input or use the local report.") from None
