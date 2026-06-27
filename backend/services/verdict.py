"""
Verdict Engine — translate a numeric risk score into a human-readable
verdict with reasons and recommended actions.
"""

from __future__ import annotations

from models.response import ScoreResult, VerdictResult
from utils.logger import logger


class VerdictEngine:
    """Generate the final user-facing verdict from a ``ScoreResult``."""

    def generate(self, score_result: ScoreResult) -> VerdictResult:
        """
        Build a ``VerdictResult`` from *score_result*.

        Returns
        -------
        VerdictResult
            verdict, summary, reasons, and recommended_actions.
        """
        score = score_result.score
        risk_level = score_result.risk_level
        factors = score_result.contributing_factors

        verdict = self._verdict_label(score)
        summary = self._summary(score, risk_level, factors)
        reasons = self._reasons(factors)
        actions = self._recommended_actions(score)

        logger.info("Verdict: {} (score={})", verdict, score)

        return VerdictResult(
            verdict=verdict,
            summary=summary,
            reasons=reasons,
            recommended_actions=actions,
        )

    # ── Helpers ──────────────────────────────────────────

    @staticmethod
    def _verdict_label(score: int) -> str:
        if score <= 20:
            return "Safe"
        if score <= 50:
            return "Suspicious"
        if score <= 75:
            return "High Risk"
        return "Likely Scam"

    @staticmethod
    def _summary(score: int, risk_level: str, factors: list[str]) -> str:
        if score <= 20:
            return "The message appears safe. No significant scam indicators were found."
        if score <= 50:
            return (
                f"The message has some suspicious characteristics ({len(factors)} "
                f"indicator(s) detected). Exercise caution."
            )
        if score <= 75:
            return (
                f"The message shows multiple high-risk scam indicators "
                f"({len(factors)} detected). Treat with extreme caution."
            )
        return (
            f"The message contains strong scam/phishing indicators "
            f"({len(factors)} detected). This is very likely a scam."
        )

    @staticmethod
    def _reasons(factors: list[str]) -> list[str]:
        """Strip the weight annotation for user-facing output."""
        cleaned: list[str] = []
        for f in factors:
            # Remove the " (+NN)" suffix
            label = f.rsplit(" (+", 1)[0]
            cleaned.append(label)
        return cleaned

    @staticmethod
    def _recommended_actions(score: int) -> list[str]:
        if score <= 20:
            return ["No immediate action needed."]

        actions: list[str] = []
        if score > 20:
            actions.append("Do not click any links in the message.")
        if score > 30:
            actions.append("Do not share personal or financial information.")
        if score > 40:
            actions.append("Never share OTP, PIN, or CVV with anyone.")
        if score > 50:
            actions.append("Block the sender immediately.")
        if score > 60:
            actions.append("Report to your bank if financial details were shared.")
        if score > 70:
            actions.append("File a complaint at https://cybercrime.gov.in")
        if score > 80:
            actions.append("Report to the National Cyber Crime Helpline: 1930")
        return actions
