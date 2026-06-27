"""
OCR Service — extract text from images via an OpenAI-compatible Vision API.

Supports any provider that exposes the ``/chat/completions`` endpoint with
vision capabilities (OpenAI GPT-4o, Qwen2.5-VL, LLaVA, etc.).

The concrete endpoint, key, and model are read from ``Settings``.
"""

from __future__ import annotations

import base64
from typing import TYPE_CHECKING

from openai import AsyncOpenAI

from utils.logger import logger

if TYPE_CHECKING:
    from config import Settings


class OCRService:
    """Stateless service that turns an image into plain text."""

    def __init__(self, settings: "Settings") -> None:
        self._client = AsyncOpenAI(
            base_url=settings.OCR_BASE_URL,
            api_key=settings.OCR_API_KEY,
        )
        self._model = settings.OCR_MODEL

    async def extract_text(self, image_bytes: bytes, mime_type: str = "image/png") -> str:
        """
        Send *image_bytes* to the Vision API and return the extracted text.

        Parameters
        ----------
        image_bytes:
            Raw bytes of the image file.
        mime_type:
            MIME type of the image (e.g. ``image/png``, ``image/jpeg``).

        Returns
        -------
        str
            The text content extracted from the image, or an empty string
            if nothing was recognised.
        """
        logger.info("OCR: sending image ({} bytes) to model={}", len(image_bytes), self._model)

        b64_image = base64.b64encode(image_bytes).decode("utf-8")
        data_uri = f"data:{mime_type};base64,{b64_image}"

        response = await self._client.chat.completions.create(
            model=self._model,
            messages=[
                {
                    "role": "system",
                    "content": (
                        "You are an OCR assistant. Extract ALL text visible in the "
                        "image exactly as it appears. Return ONLY the extracted text, "
                        "nothing else. If no text is found, return an empty string."
                    ),
                },
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "image_url",
                            "image_url": {"url": data_uri},
                        },
                        {
                            "type": "text",
                            "text": "Extract all text from this image.",
                        },
                    ],
                },
            ],
            max_tokens=2048,
            temperature=0.0,
        )

        extracted = (response.choices[0].message.content or "").strip()
        logger.info("OCR: extracted {} characters", len(extracted))
        return extracted
