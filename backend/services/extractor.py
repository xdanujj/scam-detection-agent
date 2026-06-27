"""
Extraction Service — pull structured data out of raw text.

Uses regex for URLs, emails, and phone numbers.
Uses an LLM call (JSON mode) for company-name extraction.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import orjson
from openai import AsyncOpenAI

from models.request import ExtractedInfo
from utils.logger import logger
from utils.regex import (
    extract_domains_from_urls,
    extract_emails,
    extract_phones,
    extract_urls,
)

if TYPE_CHECKING:
    from config import Settings


class ExtractionService:
    """Extract URLs, domains, phones, emails, and company names from text."""

    def __init__(self, settings: "Settings") -> None:
        self._client = AsyncOpenAI(
            base_url=settings.LLM_BASE_URL,
            api_key=settings.LLM_API_KEY,
        )
        self._model = settings.LLM_MODEL

    async def extract(self, text: str) -> ExtractedInfo:
        """
        Run all extractors on *text* and return an ``ExtractedInfo``.

        Regex extractors are synchronous (fast); the company-name
        extractor uses the LLM asynchronously.
        """
        logger.info("Extraction: starting on {} characters of text", len(text))

        urls = extract_urls(text)
        domains = extract_domains_from_urls(urls)
        phones = extract_phones(text)
        emails = extract_emails(text)
        companies = await self._extract_companies(text)

        info = ExtractedInfo(
            urls=urls,
            domains=domains,
            phones=phones,
            emails=emails,
            companies=companies,
        )
        logger.info(
            "Extraction: urls={} domains={} phones={} emails={} companies={}",
            len(urls), len(domains), len(phones), len(emails), len(companies),
        )
        return info

    async def _extract_companies(self, text: str) -> list[str]:
        """Use the LLM to extract company / organisation names."""
        try:
            response = await self._client.chat.completions.create(
                model=self._model,
                messages=[
                    {
                        "role": "system",
                        "content": (
                            "You are a named-entity extraction assistant. "
                            "Extract all company names, bank names, financial "
                            "institution names, and organisation names from the "
                            "user-provided text.\n\n"
                            "Return ONLY a JSON object in this exact format:\n"
                            '{"companies": ["Company A", "Company B"]}\n\n'
                            "If no companies are found, return:\n"
                            '{"companies": []}\n\n'
                            "Do NOT include any markdown formatting or extra text."
                        ),
                    },
                    {"role": "user", "content": text},
                ],
                max_tokens=512,
                temperature=0.0,
            )

            raw = (response.choices[0].message.content or "").strip()
            # Strip markdown fences if the model wraps its output
            if raw.startswith("```"):
                raw = raw.split("\n", 1)[-1].rsplit("```", 1)[0].strip()

            data = orjson.loads(raw.encode())
            companies: list[str] = data.get("companies", [])
            return companies

        except Exception as exc:
            logger.warning("Extraction: company extraction failed — {}", exc)
            return []
