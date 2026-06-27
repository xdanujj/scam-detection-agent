"""
Response models (outbound payloads and per-module result schemas).
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


# ── Per-module result models ─────────────────────────────

class SafeBrowsingResult(BaseModel):
    """Result from the Google Safe Browsing check."""

    safe: bool = True
    unsafe_urls: list[str] = Field(default_factory=list)
    threats: list[dict[str, Any]] = Field(default_factory=list)
    error: str | None = None


class RBIVerificationResult(BaseModel):
    """Result from RBI registered-entity fuzzy matching."""

    matched: bool = False
    confidence: float = 0.0
    registered: bool = False
    matched_name: str | None = None
    queried_companies: list[str] = Field(default_factory=list)
    error: str | None = None


class DomainDetail(BaseModel):
    """WHOIS intelligence for a single domain."""

    domain: str
    creation_date: str | None = None
    expiry_date: str | None = None
    registrar: str | None = None
    domain_age_days: int | None = None
    domain_risk: str = "unknown"
    suspicious_tld: bool = False


class DomainIntelligenceResult(BaseModel):
    """Aggregated domain intelligence across all extracted domains."""

    domains_checked: int = 0
    results: list[DomainDetail] = Field(default_factory=list)
    highest_risk: str = "unknown"
    error: str | None = None


class LLMAnalysisResult(BaseModel):
    """Structured scam-indicator analysis from the LLM."""

    urgency: bool = False
    pressure_language: bool = False
    asks_for_money: bool = False
    asks_bank_details: bool = False
    asks_otp: bool = False
    fake_offer: bool = False
    reward_scam: bool = False
    phishing: bool = False
    confidence: float = 0.0
    reason: str = ""
    error: str | None = None


# ── Composite models ────────────────────────────────────

class ModuleResults(BaseModel):
    """Container for all verification-module outputs."""

    safe_browsing: SafeBrowsingResult | None = None
    rbi: RBIVerificationResult | None = None
    domain: DomainIntelligenceResult | None = None
    llm: LLMAnalysisResult | None = None


class ScoreResult(BaseModel):
    """Output of the deterministic Risk Scoring Engine."""

    score: int = 0
    risk_level: str = "SAFE"
    contributing_factors: list[str] = Field(default_factory=list)


class VerdictResult(BaseModel):
    """Final human-readable verdict."""

    verdict: str = "Safe"
    summary: str = ""
    reasons: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)


class ScanResponse(BaseModel):
    """Top-level API response for POST /scan."""

    score: int
    risk_level: str
    verdict: str
    summary: str
    reasons: list[str]
    recommended_actions: list[str]
    modules: ModuleResults
