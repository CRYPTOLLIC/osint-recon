"""Shared HTTP session: consistent user-agent, timeouts, retry/backoff, and a
simple per-host soft rate limiter so modules don't hammer any one target.
Stage 2 swaps this for an async httpx version without changing module code
much, since modules only ever call `session.get(...)`.
"""
from __future__ import annotations

import time
from collections import defaultdict
from urllib.parse import urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from .config import Config
from .logger import get_logger

logger = get_logger(__name__)


class RateLimitedSession:
    def __init__(self, config: Config):
        self.config = config
        self.timeout = config.get("http.timeout_seconds", 10)
        self.rps = config.get("http.requests_per_second", 2)
        self._last_call: dict[str, float] = defaultdict(float)

        self._session = requests.Session()
        self._session.headers.update(
            {"User-Agent": config.get("http.user_agent", "osint-recon/0.1")}
        )
        retries = Retry(
            total=config.get("http.max_retries", 3),
            backoff_factor=0.75,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=["GET", "HEAD", "POST"],
        )
        adapter = HTTPAdapter(max_retries=retries)
        self._session.mount("https://", adapter)
        self._session.mount("http://", adapter)

    def _throttle(self, url: str) -> None:
        host = urlparse(url).netloc
        min_interval = 1.0 / self.rps if self.rps > 0 else 0
        elapsed = time.monotonic() - self._last_call[host]
        if elapsed < min_interval:
            time.sleep(min_interval - elapsed)
        self._last_call[host] = time.monotonic()

    def get(self, url: str, **kwargs):
        self._throttle(url)
        kwargs.setdefault("timeout", self.timeout)
        logger.debug("GET %s", url)
        return self._session.get(url, **kwargs)

    def head(self, url: str, **kwargs):
        self._throttle(url)
        kwargs.setdefault("timeout", self.timeout)
        logger.debug("HEAD %s", url)
        return self._session.head(url, **kwargs)

    def post(self, url: str, **kwargs):
        self._throttle(url)
        kwargs.setdefault("timeout", self.timeout)
        logger.debug("POST %s", url)
        return self._session.post(url, **kwargs)
