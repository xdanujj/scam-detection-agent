"""
Request models (inbound payloads and internal data objects).
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class ScanTextRequest(BaseModel):
    """JSON body when the client sends plain text."""

    text: str = Field(..., min_length=1, description="Raw message text to analyse.")


class ExtractedInfo(BaseModel):
    """Structured data pulled out of raw text by the Extraction Service."""

    urls: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
    phones: list[str] = Field(default_factory=list)
    emails: list[str] = Field(default_factory=list)
    companies: list[str] = Field(default_factory=list)
