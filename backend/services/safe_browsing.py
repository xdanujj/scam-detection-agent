"""
Safe Browsing Service — check URLs against the Google Safe Browsing API v4.

Docs: https://developers.google.com/safe-browsing/v4/lookup-api
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

import httpx

from models.response import SafeBrowsingResult
from utils.logger import logger

if TYPE_CHECKING:
    from config import Settings

_API_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"


class SafeBrowsingService:
    """Check a list of URLs against Google Safe Browsing."""

    def __init__(self, settings: "Settings") -> None:
        self._api_key = settings.GOOGLE_SAFE_BROWSING_KEY

    async def check_urls(self, urls: list[str]) -> SafeBrowsingResult:
        """
        Query the Safe Browsing Lookup API for *urls*.

        Returns a ``SafeBrowsingResult`` with ``safe=True`` when no threats
        are found, or ``safe=False`` with details otherwise.
        """
        if not urls:
            logger.info("SafeBrowsing: no URLs to check")
            return SafeBrowsingResult(safe=True)

        if not self._api_key:
            logger.warning("SafeBrowsing: API key not configured — skipping")
            return SafeBrowsingResult(safe=True, error="API key not configured")

        logger.info("SafeBrowsing: checking {} URL(s)", len(urls))

        payload: dict[str, Any] = {
            "client": {
                "clientId": "scam-detection-agent",
                "clientVersion": "1.0.0",
            },
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION",
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": u} for u in urls],
            },
        }

        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.post(
                    _API_URL,
                    params={"key": self._api_key},
                    json=payload,
                )
                resp.raise_for_status()
                data = resp.json()

            matches: list[dict[str, Any]] = data.get("matches", [])

            if not matches:
                logger.info("SafeBrowsing: all URLs are safe")
                return SafeBrowsingResult(safe=True)

            unsafe_urls = list({m["threat"]["url"] for m in matches})
            threats = [
                {
                    "url": m["threat"]["url"],
                    "threat_type": m.get("threatType", "UNKNOWN"),
                    "platform": m.get("platformType", "UNKNOWN"),
                }
                for m in matches
            ]

            logger.warning("SafeBrowsing: {} unsafe URL(s) found", len(unsafe_urls))
            return SafeBrowsingResult(safe=False, unsafe_urls=unsafe_urls, threats=threats)

        except Exception as exc:
            logger.error("SafeBrowsing: request failed — {}", exc)
            return SafeBrowsingResult(safe=True, error=str(exc))
