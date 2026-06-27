"""
Domain Intelligence Service — WHOIS lookups and risk heuristics.

Uses ``python-whois`` (synchronous library) wrapped with
``asyncio.to_thread`` so it never blocks the event loop.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
from typing import TYPE_CHECKING

import whois  # python-whois

from models.response import DomainDetail, DomainIntelligenceResult
from utils.logger import logger

if TYPE_CHECKING:
    from config import Settings

# TLDs frequently abused by scam / phishing domains
_SUSPICIOUS_TLDS: set[str] = {
    ".xyz", ".top", ".buzz", ".club", ".loan", ".work",
    ".click", ".link", ".online", ".site", ".icu", ".fun",
    ".rest", ".surf", ".monster", ".tk", ".ml", ".ga", ".cf", ".gq",
}


class DomainIntelligenceService:
    """Run WHOIS lookups and compute per-domain risk signals."""

    def __init__(self, _settings: "Settings | None" = None) -> None:
        pass  # no config needed today

    async def analyse(self, domains: list[str]) -> DomainIntelligenceResult:
        """
        Perform WHOIS lookups on all *domains* concurrently and return
        an aggregated ``DomainIntelligenceResult``.
        """
        if not domains:
            logger.info("Domain: no domains to analyse")
            return DomainIntelligenceResult()

        logger.info("Domain: analysing {} domain(s)", len(domains))

        tasks = [self._lookup(d) for d in domains]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        details: list[DomainDetail] = []
        highest_risk = "low"
        risk_order = {"low": 0, "medium": 1, "high": 2, "critical": 3}

        for res in results:
            if isinstance(res, Exception):
                logger.warning("Domain: lookup failed — {}", res)
                continue
            details.append(res)
            if risk_order.get(res.domain_risk, 0) > risk_order.get(highest_risk, 0):
                highest_risk = res.domain_risk

        return DomainIntelligenceResult(
            domains_checked=len(domains),
            results=details,
            highest_risk=highest_risk,
        )

    async def _lookup(self, domain: str) -> DomainDetail:
        """Run a single WHOIS lookup in a thread pool."""
        try:
            w = await asyncio.to_thread(whois.whois, domain)
        except Exception as exc:
            logger.warning("Domain: WHOIS failed for {} — {}", domain, exc)
            tld_suspicious = self._is_suspicious_tld(domain)
            return DomainDetail(
                domain=domain,
                domain_risk="high" if tld_suspicious else "medium",
                suspicious_tld=tld_suspicious,
            )

        creation_date = self._normalise_date(w.creation_date)
        expiry_date = self._normalise_date(w.expiration_date)
        registrar = w.registrar if isinstance(w.registrar, str) else (
            w.registrar[0] if isinstance(w.registrar, list) and w.registrar else None
        )

        age_days: int | None = None
        if creation_date:
            try:
                dt = datetime.fromisoformat(creation_date)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                age_days = (datetime.now(timezone.utc) - dt).days
            except (ValueError, TypeError):
                pass

        suspicious_tld = self._is_suspicious_tld(domain)
        domain_risk = self._assess_risk(age_days, suspicious_tld, registrar)

        return DomainDetail(
            domain=domain,
            creation_date=creation_date,
            expiry_date=expiry_date,
            registrar=registrar,
            domain_age_days=age_days,
            domain_risk=domain_risk,
            suspicious_tld=suspicious_tld,
        )

    # ── Helpers ──────────────────────────────────────────

    @staticmethod
    def _normalise_date(raw: object) -> str | None:
        """Convert a whois date (or list of dates) to ISO string."""
        if raw is None:
            return None
        if isinstance(raw, list):
            raw = raw[0] if raw else None
        if isinstance(raw, datetime):
            return raw.isoformat()
        if isinstance(raw, str):
            return raw
        return None

    @staticmethod
    def _is_suspicious_tld(domain: str) -> bool:
        """Return ``True`` if the domain uses a commonly-abused TLD."""
        for tld in _SUSPICIOUS_TLDS:
            if domain.lower().endswith(tld):
                return True
        return False

    @staticmethod
    def _assess_risk(
        age_days: int | None,
        suspicious_tld: bool,
        registrar: str | None,
    ) -> str:
        """Heuristic risk label for a single domain."""
        risk = 0
        if age_days is not None and age_days < 30:
            risk += 2
        elif age_days is not None and age_days < 90:
            risk += 1
        if suspicious_tld:
            risk += 2
        if registrar is None:
            risk += 1

        if risk >= 4:
            return "critical"
        if risk >= 3:
            return "high"
        if risk >= 2:
            return "medium"
        return "low"
