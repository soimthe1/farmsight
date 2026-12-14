"""
Tier 4: narrative and recommendation.

Hard boundary: this layer never decides whether something is wrong. It receives
findings that the deterministic and statistical tiers already produced, and its
only jobs are to explain them in plain language and suggest what to do.

Two reasons that boundary is non-negotiable:
  - An operator must be able to trace any alert back to a number and a
    threshold. "The model thought so" does not survive review.
  - The model runs locally on modest hardware in an air-gapped estate. If it is
    slow or unavailable, monitoring must degrade to silent-but-correct, not to
    blind. Every call here has a deterministic fallback.

Provider/transport concerns (Ollama vs. OpenAI-compatible, JSON recovery,
embeddings, health) live in app/llm/client.py and are shared with the
assistant and fleet-report generators - this module only holds the incident
narration prompt and its validation/fallback rules.
"""
from __future__ import annotations

from typing import Any

import structlog

from app.analysis.correlation import CorrelatedIncident
from app.llm.client import llm_client, parse_json_response

log = structlog.get_logger(__name__)

SYSTEM_PROMPT = """You are the analysis writer for an IIS monitoring platform used by \
infrastructure administrators in a secure, air-gapped environment.

You will receive a JSON incident containing findings that have ALREADY been detected by \
deterministic rules and statistical analysis. Your job is to explain and advise. It is not \
to decide whether a problem exists - that has been established.

Rules:
- Never contradict the findings or claim a finding is a false positive.
- Never invent metrics, thresholds, event IDs or values that are not in the input.
- Be specific about IIS internals: app pools, worker processes, http.sys queues, the CLR \
thread pool, the managed pipeline.
- If evidence is thin, say what additional signal would confirm it rather than speculating.
- If the context includes past incidents with resolution notes, and one is genuinely similar,
  say so explicitly and let it inform the recommendations - but never claim a match that isn't
  supported by the data given.
- Recommendations must be concrete and ordered by what to check first. Mark anything that \
restarts a pool or drops connections as disruptive.
- Write for an experienced administrator. No filler, no reassurance, no apologies.

Return ONLY valid JSON, no markdown fences and no preamble, in exactly this shape:
{
  "summary_en": "2-4 sentences explaining what is happening and why it matters.",
  "summary_ar": "The same explanation in formal Modern Standard Arabic.",
  "probable_cause_en": "One sentence naming the most likely cause.",
  "probable_cause_ar": "The same in Arabic.",
  "recommendations": [
    {
      "action_en": "Imperative instruction.",
      "action_ar": "The same in Arabic.",
      "rationale_en": "Why this step, in one sentence.",
      "rationale_ar": "The same in Arabic.",
      "disruptive": false,
      "priority": 1
    }
  ]
}"""


class NarrativeService:
    """Thin wrapper around the shared LlmClient. Kept as its own class (rather
    than calling llm_client directly from the orchestrator) so the incident
    prompt, validation and fallback stay colocated and unit-testable on their
    own."""

    def __init__(self) -> None:
        self._llm = llm_client

    async def aclose(self) -> None:
        await self._llm.aclose()

    # ------------------------------------------------------------------ #
    async def describe(self, incident: CorrelatedIncident, context: dict[str, Any] | None = None) -> dict[str, Any]:
        if not self._llm.cfg.enabled:
            return _fallback(incident)

        payload = _build_payload(incident, context or {})
        try:
            import json as _json
            text = await self._llm.complete(SYSTEM_PROMPT, _json.dumps(payload, ensure_ascii=False, default=str))
            parsed = parse_json_response(text)
            if parsed is None:
                log.warning("narrative_unparseable", correlation_key=incident.correlation_key)
                return _fallback(incident)
            return _validate(parsed, incident)
        except Exception as exc:  # noqa: BLE001 - never let the model break the pipeline
            log.warning("narrative_failed", error=str(exc), correlation_key=incident.correlation_key)
            return _fallback(incident)

    async def embed(self, text: str) -> list[float] | None:
        return await self._llm.embed(text)

    async def health(self) -> dict[str, Any]:
        return await self._llm.health()


# --------------------------------------------------------------------------- #
def _build_payload(incident: CorrelatedIncident, context: dict[str, Any]) -> dict[str, Any]:
    return {
        "incident": {
            "severity": incident.severity,
            "title": incident.title_en,
            "affected": incident.affected_entities,
            "predicted_breach_at": incident.predicted_breach_at.isoformat()
            if incident.predicted_breach_at else None,
        },
        "findings": [
            {
                "rule": f.rule_id,
                "detector": f.detector,
                "severity": f.severity,
                "title": f.title_en,
                "entity": {"type": f.entity_type, "name": f.entity_name},
                "value": f.metric_value,
                "threshold": f.threshold_value,
                "evidence": f.evidence,
            }
            for f in incident.findings[:12]
        ],
        "context": context,
    }


def _validate(parsed: dict[str, Any], incident: CorrelatedIncident) -> dict[str, Any]:
    """Keep only the fields we asked for, and never let an empty model response
    replace a usable deterministic summary."""
    fallback = _fallback(incident)
    recs = []
    for r in (parsed.get("recommendations") or [])[:6]:
        if not isinstance(r, dict) or not r.get("action_en"):
            continue
        recs.append({
            "action_en": str(r.get("action_en"))[:500],
            "action_ar": str(r.get("action_ar") or "")[:500],
            "rationale_en": str(r.get("rationale_en") or "")[:500],
            "rationale_ar": str(r.get("rationale_ar") or "")[:500],
            "disruptive": bool(r.get("disruptive", False)),
            "priority": int(r.get("priority", 99)),
        })
    recs.sort(key=lambda r: r["priority"])

    return {
        "summary_en": str(parsed.get("summary_en") or fallback["summary_en"])[:2000],
        "summary_ar": str(parsed.get("summary_ar") or fallback["summary_ar"])[:2000],
        "probable_cause_en": str(parsed.get("probable_cause_en") or "")[:500],
        "probable_cause_ar": str(parsed.get("probable_cause_ar") or "")[:500],
        "recommendations": recs or fallback["recommendations"],
        "generated_by": "llm",
    }


def _fallback(incident: CorrelatedIncident) -> dict[str, Any]:
    """Deterministic summary used when the model is disabled, unreachable or
    returns something unusable. Monitoring stays correct without it."""
    lines_en = [incident.title_en]
    lines_ar = [incident.title_ar]
    for f in incident.findings[:5]:
        if f.metric_value is not None and f.threshold_value is not None:
            lines_en.append(f"{f.title_en} (measured {f.metric_value:,.1f}, threshold {f.threshold_value:,.1f}).")
            lines_ar.append(f"{f.title_ar} (القيمة {f.metric_value:,.1f}، الحد {f.threshold_value:,.1f}).")
        else:
            lines_en.append(f"{f.title_en}.")
            lines_ar.append(f"{f.title_ar}.")

    return {
        "summary_en": " ".join(lines_en),
        "summary_ar": " ".join(lines_ar),
        "probable_cause_en": "",
        "probable_cause_ar": "",
        "recommendations": [
            {
                "action_en": "Review the evidence attached to each finding.",
                "action_ar": "راجع الأدلة المرفقة بكل نتيجة.",
                "rationale_en": "Narrative generation is unavailable, so raw evidence is the source of truth.",
                "rationale_ar": "توليد الشرح غير متاح، لذا فإن الأدلة الأولية هي المرجع.",
                "disruptive": False,
                "priority": 1,
            }
        ],
        "generated_by": "fallback",
    }


narrative_service = NarrativeService()
