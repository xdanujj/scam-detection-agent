"""
RBI Verification Service — fuzzy-match extracted company names against
a local CSV of RBI-registered entities using RapidFuzz.
"""

from __future__ import annotations

import csv
from pathlib import Path
from typing import TYPE_CHECKING

from rapidfuzz import fuzz, process

from models.response import RBIVerificationResult
from utils.logger import logger

if TYPE_CHECKING:
    from config import Settings

_CSV_PATH = Path(__file__).resolve().parent.parent / "data" / "rbi_registered.csv"
_MATCH_THRESHOLD = 75  # Minimum fuzzy score to consider a match


class RBIVerificationService:
    """Compare company names against the RBI-registered entities list."""

    def __init__(self, _settings: "Settings | None" = None) -> None:
        self._entities: list[str] = []
        self._load_csv()

    def _load_csv(self) -> None:
        """Load entity names from the CSV into memory."""
        if not _CSV_PATH.exists():
            logger.warning("RBI: CSV not found at {}", _CSV_PATH)
            return

        with open(_CSV_PATH, newline="", encoding="utf-8") as fh:
            reader = csv.DictReader(fh)
            for row in reader:
                name = row.get("entity_name", "").strip()
                if name:
                    self._entities.append(name)

        logger.info("RBI: loaded {} registered entities", len(self._entities))

    async def verify(self, companies: list[str]) -> RBIVerificationResult:
        """
        Fuzzy-match each company in *companies* against the RBI register.

        Returns the **best** match across all queried companies.
        """
        if not companies:
            logger.info("RBI: no companies to verify")
            return RBIVerificationResult(queried_companies=[])

        if not self._entities:
            logger.warning("RBI: entity list is empty — cannot verify")
            return RBIVerificationResult(
                queried_companies=companies,
                error="RBI entity list not loaded",
            )

        logger.info("RBI: verifying {} company name(s)", len(companies))

        best_score: float = 0.0
        best_match: str | None = None

        for company in companies:
            result = process.extractOne(
                company,
                self._entities,
                scorer=fuzz.token_sort_ratio,
                score_cutoff=_MATCH_THRESHOLD,
            )
            if result is not None:
                matched_name, score, _idx = result
                if score > best_score:
                    best_score = score
                    best_match = matched_name

        matched = best_match is not None
        registered = matched and best_score >= _MATCH_THRESHOLD

        logger.info(
            "RBI: matched={} confidence={:.1f} name={}",
            matched, best_score, best_match,
        )

        return RBIVerificationResult(
            matched=matched,
            confidence=round(best_score, 2),
            registered=registered,
            matched_name=best_match,
            queried_companies=companies,
        )
