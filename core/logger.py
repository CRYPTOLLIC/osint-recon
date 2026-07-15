"""Logging setup. Includes a redaction filter so API keys never end up in
log files even if a module accidentally logs a full request URL or header.
"""
from __future__ import annotations

import logging
import re
import sys

_SECRET_PATTERNS = [
    re.compile(r"(api[_-]?key\"?\s*[:=]\s*\"?)([A-Za-z0-9\-_]{8,})", re.IGNORECASE),
    re.compile(r"(Authorization:\s*Bearer\s+)([A-Za-z0-9\-_.]{8,})", re.IGNORECASE),
    re.compile(r"(hibp[_-]?key\"?\s*[:=]\s*\"?)([A-Za-z0-9\-_]{8,})", re.IGNORECASE),
]


class RedactSecretsFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        for pattern in _SECRET_PATTERNS:
            msg = pattern.sub(r"\1***REDACTED***", msg)
        record.msg = msg
        record.args = ()
        return True


def get_logger(name: str, level: int = logging.INFO) -> logging.Logger:
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger  # already configured

    logger.setLevel(level)
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(
        logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    )
    handler.addFilter(RedactSecretsFilter())
    logger.addHandler(handler)
    logger.propagate = False
    return logger
