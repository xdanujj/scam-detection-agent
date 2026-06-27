"""
Application-wide logger powered by Loguru.

Import ``logger`` from this module everywhere instead of
using the stdlib ``logging`` or creating ad-hoc loggers.
"""

import sys
from pathlib import Path

from loguru import logger as _loguru_logger

# ── Remove the default stderr handler ───────────────────
_loguru_logger.remove()

# ── Console handler (coloured, human-readable) ──────────
_loguru_logger.add(
    sys.stderr,
    level="DEBUG",
    format=(
        "<green>{time:YYYY-MM-DD HH:mm:ss.SSS}</green> | "
        "<level>{level: <8}</level> | "
        "<cyan>{name}</cyan>:<cyan>{function}</cyan>:<cyan>{line}</cyan> — "
        "<level>{message}</level>"
    ),
    colorize=True,
    backtrace=True,
    diagnose=True,
)

# ── File handler (JSON, rotated daily, retained 7 days) ─
_log_dir = Path("logs")
_log_dir.mkdir(exist_ok=True)

_loguru_logger.add(
    _log_dir / "scam_agent_{time:YYYY-MM-DD}.log",
    level="INFO",
    rotation="00:00",
    retention="7 days",
    compression="gz",
    serialize=True,
)

# Re-export as ``logger`` for the rest of the app.
logger = _loguru_logger
