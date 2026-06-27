"""
Scam Detection Agent — FastAPI application entry point.

Run with:
    uvicorn app:app --reload --port 8000
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import ORJSONResponse

from config import get_settings
from routers.scam import router as scam_router
from utils.logger import logger


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Startup / shutdown hooks."""
    settings = get_settings()
    logger.info("🚀 Starting {} v{}", settings.APP_NAME, settings.APP_VERSION)
    logger.info("   LLM endpoint : {}", settings.LLM_BASE_URL)
    logger.info("   LLM model    : {}", settings.LLM_MODEL)
    logger.info("   OCR provider : {}", settings.OCR_PROVIDER)
    logger.info("   OCR model    : {}", settings.OCR_MODEL)
    yield
    logger.info("👋 Shutting down {}", settings.APP_NAME)


settings = get_settings()

app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description=(
        "REST API backend for a Telegram Scam Detection Agent. "
        "Accepts text or images and returns an explainable risk score."
    ),
    default_response_class=ORJSONResponse,
    lifespan=lifespan,
)

# ── CORS (allow Telegram bot or any front-end) ──────────
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Routers ─────────────────────────────────────────────
app.include_router(scam_router)


# ── Health check ─────────────────────────────────────────
@app.get("/health", tags=["health"])
async def health() -> dict[str, str]:
    """Liveness probe."""
    return {"status": "ok"}
