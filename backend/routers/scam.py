"""
Scam scanning router — ``POST /scan``.

Accepts **either** a JSON body ``{"text": "..."}`` **or** a multipart
form upload with an ``image`` file (and optional ``text`` field).

The content-type is inspected at runtime so a single endpoint handles
both modes seamlessly.
"""

from __future__ import annotations

import asyncio
import time
from typing import TYPE_CHECKING

from fastapi import APIRouter, Depends, HTTPException, Request, UploadFile, Body

from config import Settings, get_settings
from models.request import ExtractedInfo, ScanTextRequest
from models.response import (
    DomainIntelligenceResult,
    LLMAnalysisResult,
    ModuleResults,
    RBIVerificationResult,
    SafeBrowsingResult,
    ScanResponse,
)
from services.domain import DomainIntelligenceService
from services.extractor import ExtractionService
from services.llm import LLMAnalysisService
from services.ocr import OCRService
from services.rbi import RBIVerificationService
from services.safe_browsing import SafeBrowsingService
from services.scorer import ScoringEngine
from services.verdict import VerdictEngine
from utils.logger import logger

if TYPE_CHECKING:
    pass

router = APIRouter(tags=["scan"])


# ── Dependency factories ─────────────────────────────────

def _ocr_service(settings: Settings = Depends(get_settings)) -> OCRService:
    return OCRService(settings)


def _extraction_service(settings: Settings = Depends(get_settings)) -> ExtractionService:
    return ExtractionService(settings)


def _safe_browsing_service(settings: Settings = Depends(get_settings)) -> SafeBrowsingService:
    return SafeBrowsingService(settings)


def _rbi_service() -> RBIVerificationService:
    return RBIVerificationService()


def _domain_service() -> DomainIntelligenceService:
    return DomainIntelligenceService()


def _llm_service(settings: Settings = Depends(get_settings)) -> LLMAnalysisService:
    return LLMAnalysisService(settings)


def _scoring_engine() -> ScoringEngine:
    return ScoringEngine()


def _verdict_engine() -> VerdictEngine:
    return VerdictEngine()


# ── Request parser ───────────────────────────────────────

async def _parse_request(request: Request) -> tuple[str | None, bytes | None, str]:
    """
    Return ``(text, image_bytes, mime_type)`` regardless of content-type.

    - ``application/json`` → text from JSON body
    - ``multipart/form-data`` → optional text field + image file
    """
    content_type = request.headers.get("content-type", "")

    if "application/json" in content_type:
        body = await request.json()
        return body.get("text"), None, ""

    if "multipart/form-data" in content_type:
        form = await request.form()
        text_field = form.get("text")
        text = str(text_field) if text_field else None

        image_file = form.get("image")
        image_bytes: bytes | None = None
        mime = ""
        if image_file and isinstance(image_file, UploadFile):
            image_bytes = await image_file.read()
            mime = image_file.content_type or "image/png"

        return text, image_bytes, mime

    raise HTTPException(status_code=415, detail="Unsupported content type")


# ── Main endpoint ────────────────────────────────────────

@router.post("/scan", response_model=ScanResponse)
async def scan(
    request: Request,
    payload: ScanTextRequest | None = Body(None, description="JSON payload containing text to scan. Leave empty if uploading via multipart form."),
    ocr_svc: OCRService = Depends(_ocr_service),
    extract_svc: ExtractionService = Depends(_extraction_service),
    sb_svc: SafeBrowsingService = Depends(_safe_browsing_service),
    rbi_svc: RBIVerificationService = Depends(_rbi_service),
    domain_svc: DomainIntelligenceService = Depends(_domain_service),
    llm_svc: LLMAnalysisService = Depends(_llm_service),
    scorer: ScoringEngine = Depends(_scoring_engine),
    verdict_eng: VerdictEngine = Depends(_verdict_engine),
) -> ScanResponse:
    """
    Scan a message (text or image) for scam indicators.

    **JSON mode** — send ``{"text": "your message"}``.

    **Image mode** — send ``multipart/form-data`` with field ``image``.
    """
    t0 = time.perf_counter()
    logger.info("─── Scan request received ───")

    # ① Parse input
    text, image_bytes, mime = await _parse_request(request)

    if not text and payload:
        text = payload.text

    # ② OCR (if image)
    if image_bytes:
        logger.info("Image received ({} bytes) — running OCR", len(image_bytes))
        ocr_start = time.perf_counter()
        ocr_text = await ocr_svc.extract_text(image_bytes, mime)
        logger.info("OCR completed in {:.2f}s", time.perf_counter() - ocr_start)
        # Merge with any text field that was also provided
        text = f"{text}\n{ocr_text}" if text else ocr_text

    if not text or not text.strip():
        raise HTTPException(status_code=400, detail="No text provided and OCR returned nothing")

    # ③ Extraction
    extract_start = time.perf_counter()
    info: ExtractedInfo = await extract_svc.extract(text)
    logger.info("Extraction completed in {:.2f}s", time.perf_counter() - extract_start)

    # ④ Parallel verification modules
    logger.info("Launching parallel verification modules")
    parallel_start = time.perf_counter()

    sb_result, rbi_result, domain_result, llm_result = await _run_modules(
        text=text,
        info=info,
        sb_svc=sb_svc,
        rbi_svc=rbi_svc,
        domain_svc=domain_svc,
        llm_svc=llm_svc,
    )

    logger.info("Parallel modules completed in {:.2f}s", time.perf_counter() - parallel_start)

    # ⑤ Risk score
    score_result = scorer.score(sb_result, rbi_result, domain_result, llm_result)

    # ⑥ Verdict
    verdict_result = verdict_eng.generate(score_result)

    # ⑦ Assemble response
    response = ScanResponse(
        score=score_result.score,
        risk_level=score_result.risk_level,
        verdict=verdict_result.verdict,
        summary=verdict_result.summary,
        reasons=verdict_result.reasons,
        recommended_actions=verdict_result.recommended_actions,
        modules=ModuleResults(
            safe_browsing=sb_result,
            rbi=rbi_result,
            domain=domain_result,
            llm=llm_result,
        ),
    )

    logger.info(
        "─── Scan complete in {:.2f}s — score={} verdict={} ───",
        time.perf_counter() - t0,
        response.score,
        response.verdict,
    )
    return response


# ── Parallel module runner ───────────────────────────────

async def _run_modules(
    *,
    text: str,
    info: ExtractedInfo,
    sb_svc: SafeBrowsingService,
    rbi_svc: RBIVerificationService,
    domain_svc: DomainIntelligenceService,
    llm_svc: LLMAnalysisService,
) -> tuple[
    SafeBrowsingResult | None,
    RBIVerificationResult | None,
    DomainIntelligenceResult | None,
    LLMAnalysisResult | None,
]:
    """Fire all verification modules concurrently with ``asyncio.gather``."""

    async def _safe_browsing() -> SafeBrowsingResult | None:
        try:
            return await sb_svc.check_urls(info.urls)
        except Exception as exc:
            logger.error("Module safe_browsing failed: {}", exc)
            return SafeBrowsingResult(error=str(exc))

    async def _rbi() -> RBIVerificationResult | None:
        try:
            return await rbi_svc.verify(info.companies)
        except Exception as exc:
            logger.error("Module rbi failed: {}", exc)
            return RBIVerificationResult(error=str(exc))

    async def _domain() -> DomainIntelligenceResult | None:
        try:
            return await domain_svc.analyse(info.domains)
        except Exception as exc:
            logger.error("Module domain failed: {}", exc)
            return DomainIntelligenceResult(error=str(exc))

    async def _llm() -> LLMAnalysisResult | None:
        try:
            return await llm_svc.analyse(text)
        except Exception as exc:
            logger.error("Module llm failed: {}", exc)
            return LLMAnalysisResult(error=str(exc))

    results = await asyncio.gather(
        _safe_browsing(),
        _rbi(),
        _domain(),
        _llm(),
        return_exceptions=False,
    )

    return results[0], results[1], results[2], results[3]  # type: ignore[return-value]
