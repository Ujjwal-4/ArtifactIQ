"""Phase 11: evidence-grounded explanation, optional explicit remote LLM."""
from __future__ import annotations
import json, os, urllib.request, urllib.error
from typing import Any

def deterministic_explanation(case_id: str, analysis: dict[str, Any]) -> dict[str, Any]:
    findings = analysis.get("findings") or []
    risk = analysis.get("risk") or {}
    branches = analysis.get("next_steps") or analysis.get("branches") or []
    timeline = analysis.get("timeline") or []
    severity_counts = {}
    for finding in findings:
        key = str(finding.get("severity", "unknown")).lower(); severity_counts[key] = severity_counts.get(key, 0) + 1
    top_findings = [{"severity": f.get("severity"), "technique_id": f.get("technique_id"), "technique": f.get("technique"),
                     "basis": f.get("basis"), "event_ref": f.get("event_ref") or f.get("event_id")} for f in findings[:10]]
    next_actions = [{"priority": b["priority_score"], "action": b["title"],
                     "rationale": b["next_step"], "technique_id": b["technique_id"]} for b in branches[:8]]
    score = risk.get("score", "not calculated")
    return {"case_id": case_id, "mode": "local_evidence_grounded", "generated_at": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
            "executive_summary": f"ArtifactIQ analyzed {analysis.get('event_count', len(timeline))} normalized events and identified {len(findings)} rule-based findings. The triage score is {score}. This is a prioritization signal, not a probability of compromise or a conclusion that malicious activity occurred.",
            "severity_counts": severity_counts, "top_findings": top_findings, "recommended_next_steps": next_actions,
            "limitations": ["Findings are based on deterministic rules and supplied artifacts.", "A technique mapping is an investigative lead, not proof of malicious activity.", "Missing events or artifacts may change the interpretation.", "Validate each lead against source evidence and chain-of-custody records."],
            "remote_ai_available": bool(os.environ.get("ARTIFACTIQ_AI_BASE_URL") and os.environ.get("ARTIFACTIQ_AI_API_KEY") and os.environ.get("ARTIFACTIQ_AI_MODEL"))}

def explain_case(case_id: str, analysis: dict, use_remote: bool = False) -> dict[str, Any]:
    local = deterministic_explanation(case_id, analysis)
    if not use_remote: return local
    base = os.environ.get("ARTIFACTIQ_AI_BASE_URL", "").strip().rstrip("/")
    key = os.environ.get("ARTIFACTIQ_AI_API_KEY", "").strip()
    model = os.environ.get("ARTIFACTIQ_AI_MODEL", "").strip()
    if not (base and key and model): raise RuntimeError("Remote explanation is not configured. Set ARTIFACTIQ_AI_BASE_URL, ARTIFACTIQ_AI_API_KEY, and ARTIFACTIQ_AI_MODEL; evidence is never sent remotely unless use_remote=true is explicitly requested.")
    # Only compact derived findings are sent; raw evidence/event payloads are intentionally excluded.
    payload = {"model": model, "temperature": 0.1, "messages": [
        {"role": "system", "content": "You are a cautious digital-forensics assistant. Explain only the supplied derived findings. Do not claim causation or compromise. State uncertainty and validation steps. Return concise plain text."},
        {"role": "user", "content": json.dumps({"case_id": case_id, "summary": local["executive_summary"], "findings": local["top_findings"], "next_steps": local["recommended_next_steps"], "limitations": local["limitations"]}, ensure_ascii=False)}]}
    req = urllib.request.Request(base + "/chat/completions", data=json.dumps(payload).encode("utf-8"), headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as response: result = json.loads(response.read(2_000_000).decode("utf-8"))
        content = result["choices"][0]["message"]["content"]
        if not isinstance(content, str) or not content.strip(): raise ValueError("Provider returned an empty explanation.")
        local["mode"] = "remote_llm_on_derived_findings"; local["remote_explanation"] = content.strip(); local["remote_provider_model"] = model
        local["privacy_note"] = "Only derived finding summaries were sent to the configured endpoint after explicit opt-in; raw evidence files were not sent. Review provider retention policies before enabling."
        return local
    except (urllib.error.URLError, TimeoutError, KeyError, IndexError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Remote explanation failed: {exc}") from exc
