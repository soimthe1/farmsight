"""
Shared inference client.

Every AI-facing feature in this platform - incident narration, the "Ask FarmSight"
assistant, and fleet intelligence reports - talks to the model through this one
module, which delegates to ai_providers.py (ollama | openai, selected by the
`ai:` profiles in config/config.yaml). Nothing here decides anything; see
app/analysis/ for detection. This module only ever turns already-established
facts into text, or turns text into an embedding.

ai_providers handles the provider dialects, thinking control (asks reasoning
models not to think, retries once without the field if a server rejects it)
and strips reasoning blocks from every reply, so callers keep parsing the same
JSON contract whichever model is configured. It is synchronous (standard
library only); calls run in a worker thread so the event loop is never blocked.
"""
from __future__ import annotations

import asyncio
import json
from typing import Any

import structlog

from app.core.config import settings
from app.llm import ai_providers

log = structlog.get_logger(__name__)


class LlmClient:
    def __init__(self) -> None:
        # Application-level LLM settings (enabled, temperature, max_tokens,
        # json_mode). Provider details live in the `ai:` profiles.
        self.cfg = settings.llm

    async def aclose(self) -> None:
        """Nothing to release: ai_providers opens one connection per call."""

    async def complete(self, system_prompt: str, user_content: str) -> str:
        """One chat completion. Raises on transport/HTTP failure - callers are
        expected to catch and fall back to a deterministic answer, the same
        pattern narrative generation has always used.

        Returns the ANSWER only; reasoning is removed by ai_providers.
        """
        profile = ai_providers.profile("default")
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_content},
        ]
        return await asyncio.to_thread(
            ai_providers.chat,
            messages,
            "default",
            # Ollama always gets format=json (its constrained decoding is the
            # strongest JSON guarantee available); OpenAI-compatible servers
            # get response_format only when json_mode allows it.
            json_mode=self.cfg.json_mode or profile["provider"] == "ollama",
            temperature=self.cfg.temperature,
            max_tokens=self.cfg.max_tokens,
        )

    # ------------------------------------------------------------------ #
    async def embed(self, text: str) -> list[float] | None:
        """Text to vector, using the `ai.embed` profile.

        Nothing in the product calls this today: incident similarity matches
        on the rules and entities that were actually recorded, which is both
        more precise and explainable. Kept so embeddings are one call away if
        they are ever wanted again. Returns None when unavailable.
        """
        if not self.cfg.enabled or not ai_providers.enabled("embed"):
            return None
        try:
            vectors = await asyncio.to_thread(ai_providers.embed, [text], "embed")
            return vectors[0] if vectors else None
        except ai_providers.AIError as exc:
            log.debug("embedding_failed", error=str(exc))
            return None

    async def health(self) -> dict[str, Any]:
        """Reports reachability and whether the configured model is actually
        served. Getting this wrong is the most common deployment mistake -
        the endpoint answers, but the model name is different from what was
        configured, so every AI feature silently falls back."""
        profile = ai_providers.profile("default")
        base = {"provider": profile["provider"], "model": profile["model"],
                "thinking": "suppressed" if profile["suppress_thinking"] else "enabled"}
        if not self.cfg.enabled:
            return {"enabled": False, "reachable": False, **base}
        result = await asyncio.to_thread(ai_providers.check, "default")
        if "error" in result:
            return {"enabled": True, "reachable": False, **base, "error": result["error"]}
        return {"enabled": True, "reachable": True, **base,
                "model_present": bool(result.get("model_available"))}


def parse_json_response(text: str) -> dict[str, Any] | None:
    """Models occasionally wrap JSON in markdown fences or add a stray
    preamble sentence even when told not to. Recover what we can rather than
    discarding a usable answer over formatting. Reasoning blocks are already
    removed by ai_providers before the text gets here."""
    cleaned = (text or "").strip()
    if cleaned.startswith("```"):
        cleaned = cleaned.split("```")[1]
        if cleaned.startswith("json"):
            cleaned = cleaned[4:]
    cleaned = cleaned.strip()
    try:
        return json.loads(cleaned)
    except json.JSONDecodeError:
        start, end = cleaned.find("{"), cleaned.rfind("}")
        if start >= 0 and end > start:
            try:
                return json.loads(cleaned[start:end + 1])
            except json.JSONDecodeError:
                return None
    return None


llm_client = LlmClient()
