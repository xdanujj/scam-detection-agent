"""
LLM Analysis Service — structured scam-indicator analysis via an
OpenAI-compatible chat endpoint.

The model is instructed to return strict JSON (no markdown).
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import orjson
from openai import AsyncOpenAI

from models.response import LLMAnalysisResult
from utils.logger import logger

if TYPE_CHECKING:
    from config import Settings

_SYSTEM_PROMPT = """\
You are an expert scam detection analyst.
Analyse the user-provided message for scam, fraud, and phishing indicators.

Return ONLY a valid JSON object with these exact boolean/numeric/string fields.
Do NOT wrap the output in markdown code fences.
Do NOT add any text before or after the JSON.

{
  "urgency": true or false,
  "pressure_language": true or false,
  "asks_for_money": true or false,
  "asks_bank_details": true or false,
  "asks_otp": true or false,
  "fake_offer": true or false,
  "reward_scam": true or false,
  "phishing": true or false,
  "confidence": 0.0 to 1.0,
  "reason": "brief one-line explanation"
}
"""


class LLMAnalysisService:
    """Analyse message text for scam indicators using an LLM."""

    def __init__(self, settings: "Settings") -> None:
        self._client = AsyncOpenAI(
            base_url=settings.LLM_BASE_URL,
            api_key=settings.LLM_API_KEY,
        )
        self._model = settings.LLM_MODEL

    async def analyse(self, text: str) -> LLMAnalysisResult:
        """
        Send *text* to the LLM and parse the structured JSON response
        into an ``LLMAnalysisResult``.
        """
        logger.info("LLM: analysing {} characters with model={}", len(text), self._model)

        try:
            response = await self._client.chat.completions.create(
                model=self._model,
                messages=[
                    {"role": "system", "content": _SYSTEM_PROMPT},
                    {"role": "user", "content": text},
                ],
                max_tokens=512,
                temperature=0.0,
            )

            raw = (response.choices[0].message.content or "").strip()

            # Strip markdown fences if model wraps output
            if raw.startswith("```"):
                raw = raw.split("\n", 1)[-1].rsplit("```", 1)[0].strip()

            data: dict = orjson.loads(raw.encode())  # type: ignore[assignment]

            result = LLMAnalysisResult(
                urgency=bool(data.get("urgency", False)),
                pressure_language=bool(data.get("pressure_language", False)),
                asks_for_money=bool(data.get("asks_for_money", False)),
                asks_bank_details=bool(data.get("asks_bank_details", False)),
                asks_otp=bool(data.get("asks_otp", False)),
                fake_offer=bool(data.get("fake_offer", False)),
                reward_scam=bool(data.get("reward_scam", False)),
                phishing=bool(data.get("phishing", False)),
                confidence=float(data.get("confidence", 0.0)),
                reason=str(data.get("reason", "")),
            )
            logger.info("LLM: confidence={:.2f} reason={}", result.confidence, result.reason)
            return result

        except Exception as exc:
            logger.error("LLM: analysis failed — {}", exc)
            return LLMAnalysisResult(error=str(exc))
