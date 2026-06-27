"""
Risk Scoring Engine — deterministic, weight-based scoring.

Each verification signal contributes a fixed number of points.
The final score is clamped to [0, 100].
"""

from __future__ import annotations

from models.response import (
    DomainIntelligenceResult,
    LLMAnalysisResult,
    RBIVerificationResult,
    SafeBrowsingResult,
    ScoreResult,
)
from utils.logger import logger

# ── Weight table ─────────────────────────────────────────
_WEIGHT_UNSAFE_URL = 35
_WEIGHT_COMPANY_NOT_REGISTERED = 25
_WEIGHT_DOMAIN_YOUNG = 20
_WEIGHT_URGENCY = 10
_WEIGHT_PRESSURE = 10
_WEIGHT_OTP_REQUEST = 25
_WEIGHT_BANK_DETAILS = 20
_WEIGHT_FAKE_REWARD = 20
_WEIGHT_PHISHING = 15
_WEIGHT_ASKS_MONEY = 15
_WEIGHT_SUSPICIOUS_TLD = 10


class ScoringEngine:
    """Combine verification signals into a single deterministic risk score."""

    def score(
        self,
        safe_browsing: SafeBrowsingResult | None,
        rbi: RBIVerificationResult | None,
        domain: DomainIntelligenceResult | None,
        llm: LLMAnalysisResult | None,
    ) -> ScoreResult:
        """
        Calculate a risk score from all module outputs.

        Parameters
        ----------
        safe_browsing, rbi, domain, llm:
            Module results — any may be ``None`` if the module failed.

        Returns
        -------
        ScoreResult
            score (0-100), risk_level, and a list of contributing factors.
        """
        total = 0
        factors: list[str] = []

        # ── Safe Browsing ────────────────────────────────
        if safe_browsing and not safe_browsing.safe:
            total += _WEIGHT_UNSAFE_URL
            factors.append(f"Unsafe URL detected (+{_WEIGHT_UNSAFE_URL})")

        # ── RBI ──────────────────────────────────────────
        if rbi and rbi.queried_companies and not rbi.registered:
            total += _WEIGHT_COMPANY_NOT_REGISTERED
            factors.append(f"Company not RBI-registered (+{_WEIGHT_COMPANY_NOT_REGISTERED})")

        # ── Domain Intelligence ──────────────────────────
        if domain and domain.results:
            for d in domain.results:
                if d.domain_age_days is not None and d.domain_age_days < 30:
                    total += _WEIGHT_DOMAIN_YOUNG
                    factors.append(
                        f"Very new domain: {d.domain} ({d.domain_age_days}d) "
                        f"(+{_WEIGHT_DOMAIN_YOUNG})"
                    )
                    break  # count once

            for d in domain.results:
                if d.suspicious_tld:
                    total += _WEIGHT_SUSPICIOUS_TLD
                    factors.append(
                        f"Suspicious TLD: {d.domain} (+{_WEIGHT_SUSPICIOUS_TLD})"
                    )
                    break  # count once

        # ── LLM Analysis ────────────────────────────────
        if llm and not llm.error:
            if llm.urgency:
                total += _WEIGHT_URGENCY
                factors.append(f"Urgency language (+{_WEIGHT_URGENCY})")
            if llm.pressure_language:
                total += _WEIGHT_PRESSURE
                factors.append(f"Pressure tactics (+{_WEIGHT_PRESSURE})")
            if llm.asks_otp:
                total += _WEIGHT_OTP_REQUEST
                factors.append(f"OTP request (+{_WEIGHT_OTP_REQUEST})")
            if llm.asks_bank_details:
                total += _WEIGHT_BANK_DETAILS
                factors.append(f"Bank details request (+{_WEIGHT_BANK_DETAILS})")
            if llm.fake_offer or llm.reward_scam:
                total += _WEIGHT_FAKE_REWARD
                factors.append(f"Fake reward / offer (+{_WEIGHT_FAKE_REWARD})")
            if llm.phishing:
                total += _WEIGHT_PHISHING
                factors.append(f"Phishing indicators (+{_WEIGHT_PHISHING})")
            if llm.asks_for_money:
                total += _WEIGHT_ASKS_MONEY
                factors.append(f"Asks for money (+{_WEIGHT_ASKS_MONEY})")

        # Clamp to 100
        score = min(total, 100)
        risk_level = self._risk_level(score)

        logger.info("Scorer: score={} risk_level={} factors={}", score, risk_level, len(factors))
        return ScoreResult(score=score, risk_level=risk_level, contributing_factors=factors)

    @staticmethod
    def _risk_level(score: int) -> str:
        """Map numeric score to a human-readable risk level."""
        if score <= 20:
            return "SAFE"
        if score <= 50:
            return "SUSPICIOUS"
        if score <= 75:
            return "HIGH"
        return "CRITICAL"
