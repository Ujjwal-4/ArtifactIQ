"""Phase 11: evidence-grounded explanation, optional explicit remote LLM."""

from __future__ import annotations
from collections import Counter
from datetime import datetime, timezone
import json
import os
import re
import urllib.request
import urllib.error
from urllib.parse import urlsplit
from typing import Any


def deterministic_explanation(case_id: str, analysis: dict[str, Any]) -> dict[str, Any]:
    findings = analysis.get("findings") or []
    risk = analysis.get("risk") or {}
    branches = analysis.get("next_steps") or analysis.get("branches") or []
    timeline = analysis.get("timeline") or []
    severity_counts = {}
    for finding in findings:
        key = str(finding.get("severity", "unknown")).lower()
        severity_counts[key] = severity_counts.get(key, 0) + 1
    top_findings = [
        {
            "severity": f.get("severity"),
            "technique_id": f.get("technique_id"),
            "technique": f.get("technique"),
            "basis": f.get("basis"),
            "event_ref": f.get("event_ref") or f.get("event_id"),
        }
        for f in findings[:10]
    ]
    next_actions = [
        {
            "priority": b["priority_score"],
            "action": b["title"],
            "rationale": b["next_step"],
            "technique_id": b["technique_id"],
        }
        for b in branches[:8]
    ]
    event_count = analysis.get("event_count", len(timeline))
    score = risk.get("score", "not calculated")
    return {
        "case_id": case_id,
        "mode": "local_evidence_grounded",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "executive_summary": f"ArtifactIQ analyzed {event_count} normalized events "
        f"and identified {len(findings)} rule-based findings. The triage score is {score}. "
        "This score prioritizes review. It cannot establish compromise or safety.",
        "severity_counts": severity_counts,
        "top_findings": top_findings,
        "recommended_next_steps": next_actions,
        "limitations": [
            "Findings are based on deterministic rules and supplied artifacts.",
            "A technique mapping is an investigative lead.",
            "Missing events or artifacts may change the interpretation.",
            "Validate each lead against source evidence and chain-of-custody records.",
        ],
        "remote_ai_available": bool(
            os.environ.get("ARTIFACTIQ_AI_BASE_URL")
            and os.environ.get("ARTIFACTIQ_AI_API_KEY")
            and os.environ.get("ARTIFACTIQ_AI_MODEL")
        ),
    }


def remote_summary(analysis: dict) -> dict:
    """Build a numeric summary independent of all local free-text fields."""
    findings = analysis.get("findings") or []
    techniques = Counter(
        f["technique_id"]
        for f in findings
        if re.fullmatch(r"T[0-9]{4}(?:\.[0-9]{3})?", str(f.get("technique_id", "")))
    )
    count = analysis.get("event_count", len(analysis.get("timeline") or []))
    score = (analysis.get("risk") or {}).get("score")
    return dict(
        events=count if type(count) is int else None,
        score=score if type(score) is int else None,
        findings=len(findings),
        technique_counts=dict(techniques.most_common(12)),
        prediction_groups=len(analysis.get("predictions") or []),
    )


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def provider_url():
    base = os.getenv("ARTIFACTIQ_AI_BASE_URL", "").strip().rstrip("/")
    parts = urlsplit(base)
    local = parts.scheme == "http" and parts.hostname in ("127.0.0.1", "::1", "localhost")
    if (
        not parts.hostname
        or parts.username is not None
        or parts.query
        or parts.fragment
        or (parts.scheme != "https" and not local)
    ):
        raise ValueError("Configure an HTTPS provider URL without credentials or query parameters.")
    return base + "/chat/completions"


def explain_case(case_id: str, analysis: dict, use_remote: bool = False) -> dict[str, Any]:
    local = deterministic_explanation(case_id, analysis)
    if use_remote is not True:
        return local
    if not local["remote_ai_available"]:
        raise RuntimeError("Remote explanation is not configured.")
    url = provider_url()
    key = os.environ["ARTIFACTIQ_AI_API_KEY"].strip()
    model = os.environ["ARTIFACTIQ_AI_MODEL"].strip()
    if not key or not model:
        raise RuntimeError("Configure the provider key and model.")
    payload = {
        "model": model,
        "temperature": 0.1,
        "messages": [
            {
                "role": "system",
                "content": (
                    "Explain the supplied forensic counts and ATT&CK mappings only. "
                    "The score prioritizes review. Never infer safety, causation or compromise. "
                    "State uncertainty and validation steps. Return concise plain text."
                ),
            },
            {"role": "user", "content": json.dumps(remote_summary(analysis))},
        ],
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.build_opener(_NoRedirect()).open(req, timeout=30) as response:
            result = json.loads(response.read(2_000_000).decode("utf-8"))
        content = result["choices"][0]["message"]["content"]
        if not isinstance(content, str) or not content.strip():
            raise ValueError("Empty explanation.")
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"Remote explanation failed (HTTP {exc.code}).") from None
    except (OSError, KeyError, IndexError, TypeError, ValueError):
        raise RuntimeError(
            "Remote explanation failed. Check the connection and provider response."
        ) from None
    local.update(
        mode="remote_llm_on_derived_findings",
        remote_explanation=content.strip(),
        remote_provider_model=model,
        privacy_note="Only counts, the triage score and ATT&CK IDs were sent after approval.",
    )
    return local
