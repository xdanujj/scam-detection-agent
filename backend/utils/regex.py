"""
Regex patterns for extracting structured data from raw text.

Each helper returns a de-duplicated list of matches.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

# ── Compiled patterns ────────────────────────────────────

_URL_PATTERN = re.compile(
    r"https?://[^\s<>\"'`,;)}\]]+",
    re.IGNORECASE,
)

_EMAIL_PATTERN = re.compile(
    r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}",
    re.IGNORECASE,
)

_PHONE_PATTERN = re.compile(
    r"""
    (?<!\d)                          # no digit before
    (?:\+?\d{1,3}[\s\-.]?)?         # optional country code
    (?:\(?\d{2,5}\)?[\s\-.]?)?      # optional area / STD code
    \d{4,5}[\s\-.]?\d{4,5}          # core number
    (?!\d)                           # no digit after
    """,
    re.VERBOSE,
)


# ── Public helpers ───────────────────────────────────────

def extract_urls(text: str) -> list[str]:
    """Return a de-duplicated list of HTTP(S) URLs found in *text*."""
    return list(dict.fromkeys(_URL_PATTERN.findall(text)))


def extract_emails(text: str) -> list[str]:
    """Return a de-duplicated list of email addresses found in *text*."""
    return list(dict.fromkeys(_EMAIL_PATTERN.findall(text)))


def extract_phones(text: str) -> list[str]:
    """Return a de-duplicated list of phone numbers found in *text*."""
    raw = _PHONE_PATTERN.findall(text)
    # Normalise whitespace inside each match
    cleaned: list[str] = []
    for num in raw:
        normalised = re.sub(r"\s+", " ", num).strip()
        if len(re.sub(r"\D", "", normalised)) >= 7:  # at least 7 digits
            cleaned.append(normalised)
    return list(dict.fromkeys(cleaned))


def extract_domains_from_urls(urls: list[str]) -> list[str]:
    """Derive unique domain names from a list of URLs."""
    domains: list[str] = []
    for url in urls:
        try:
            parsed = urlparse(url)
            host = parsed.hostname
            if host:
                domains.append(host.lower())
        except Exception:
            continue
    return list(dict.fromkeys(domains))
