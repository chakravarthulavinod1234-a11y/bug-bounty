"""Logging configuration shared by API, CLI and scanner."""

from __future__ import annotations

import logging
import sys
from logging.handlers import RotatingFileHandler

from scanner.engine.config import LOG_DIR, settings

_CONFIGURED = False


def setup_logging(level: str | None = None) -> logging.Logger:
    global _CONFIGURED
    root = logging.getLogger()
    if _CONFIGURED:
        return root

    lvl = getattr(logging, (level or settings.log_level).upper(), logging.INFO)
    root.setLevel(lvl)

    fmt = logging.Formatter(
        "%(asctime)s %(levelname)-7s %(name)s: %(message)s", "%Y-%m-%d %H:%M:%S"
    )

    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(fmt)
    root.addHandler(console)

    try:
        logfile = LOG_DIR / "nexus.log"
        file_handler = RotatingFileHandler(logfile, maxBytes=5_000_000, backupCount=3)
        file_handler.setFormatter(fmt)
        root.addHandler(file_handler)
    except OSError:  # pragma: no cover - read-only filesystem
        pass

    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
    _CONFIGURED = True
    return root
