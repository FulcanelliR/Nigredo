"""Shared logging setup."""
from __future__ import annotations

import logging
import os

def _debug_on() -> bool:
    """True only when NIGREDO_DEBUG is set to an 'on' value."""
    return os.getenv("NIGREDO_DEBUG", "").strip().lower() not in ("", "0", "false", "no", "off")

class _TracebackGate(logging.Filter):
    """Strip the traceback from a record unless debug mode is on."""
    def filter(self, record: logging.LogRecord) -> bool:
        if not _debug_on():
            record.exc_info = None
            record.exc_text = None
        return True

def get_logger(name: str) -> logging.Logger:
    log = logging.getLogger(name)
    if not log.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("[%(name)s] %(message)s"))
        handler.addFilter(_TracebackGate())
        log.addHandler(handler)
        log.propagate = False
    log.setLevel(logging.DEBUG if _debug_on() else logging.INFO)
    return log
