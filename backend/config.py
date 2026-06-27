"""
Centralised configuration loaded from environment variables.

Uses pydantic-settings so every value is validated at startup.
A cached factory (get_settings) is used as a FastAPI dependency.
"""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application-wide settings read from the .env file."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # ── Google Safe Browsing ─────────────────────────────
    GOOGLE_SAFE_BROWSING_KEY: str = ""

    # ── LLM (OpenAI-compatible) ──────────────────────────
    LLM_BASE_URL: str = "https://api.openai.com/v1"
    LLM_API_KEY: str = ""
    LLM_MODEL: str = "gpt-4o-mini"

    # ── OCR / Vision ─────────────────────────────────────
    OCR_PROVIDER: str = "openai"
    OCR_BASE_URL: str = "https://api.openai.com/v1"
    OCR_API_KEY: str = ""
    OCR_MODEL: str = "gpt-4o-mini"

    # ── Application ──────────────────────────────────────
    APP_NAME: str = "Scam Detection Agent"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = False


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a cached Settings instance (singleton)."""
    return Settings()
