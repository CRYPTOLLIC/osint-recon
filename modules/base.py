"""Every recon module subclasses BaseModule and implements `run`.

Modules declare which target kinds they accept via `accepts`, so the plugin
manager can skip modules that don't apply (e.g. don't run username_enum
against a bare domain).
"""
from __future__ import annotations

from abc import ABC, abstractmethod

from ..core.config import Config
from ..core.models import Finding, Target
from ..core.session import RateLimitedSession


class BaseModule(ABC):
    name: str = "base"
    accepts: tuple[str, ...] = ()  # e.g. ("domain",) or ("username", "email")

    def __init__(self, config: Config, session: RateLimitedSession):
        self.config = config
        self.session = session

    def supports(self, target: Target) -> bool:
        return target.kind in self.accepts

    @abstractmethod
    def run(self, target: Target) -> list[Finding]:
        """Return findings for this target. Must not raise on expected
        per-source failures (timeouts, 404s) — catch those and return
        what you have. Let unexpected exceptions bubble up so the
        plugin manager can log them against this module specifically."""
        raise NotImplementedError
