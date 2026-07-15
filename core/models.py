"""Shared data models for the OSINT recon tool.

Every module returns a list of Finding objects. Keeping this shape uniform
is what lets the plugin system, report exporters, and (later) the
persistence/correlation layer stay generic.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Confidence(str, Enum):
    CONFIRMED = "confirmed"   # directly observed (e.g. DNS record resolved)
    LIKELY = "likely"         # strong signal, not 100% (e.g. username match on a
                               # platform that doesn't distinguish "taken" from "banned")
    POSSIBLE = "possible"     # weak signal, needs human review (e.g. fuzzy name match)


@dataclass
class Finding:
    module: str                       # which module produced this, e.g. "domain_recon"
    category: str                     # e.g. "subdomain", "username", "breach", "dns_record"
    value: str                        # the actual data point, e.g. "vpn.example.com"
    source: str                       # where it came from, e.g. "crt.sh"
    confidence: Confidence = Confidence.LIKELY
    metadata: dict[str, Any] = field(default_factory=dict)
    discovered_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict[str, Any]:
        d = {
            "module": self.module,
            "category": self.category,
            "value": self.value,
            "source": self.source,
            "confidence": self.confidence.value,
            "metadata": self.metadata,
            "discovered_at": self.discovered_at,
        }
        return d


@dataclass
class Target:
    """What's being scanned. A target can be a domain, a username, or an email;
    modules declare which target types they accept."""
    raw: str
    kind: str  # "domain" | "username" | "email"


@dataclass
class ScanResult:
    target: Target
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    started_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    finished_at: str | None = None

    def add(self, findings: list[Finding]) -> None:
        self.findings.extend(findings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": {"raw": self.target.raw, "kind": self.target.kind},
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
        }
