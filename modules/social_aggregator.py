"""Social aggregator: doesn't hit new sources itself in v1. It runs after
username_enum and produces a consolidated "public footprint" summary
finding. Kept deliberately thin here — Stage 7 (entity resolution) is
where this gets genuinely smarter (fuzzy matching, bio NLP, photo hashing).
Structured as its own module now so that upgrade path doesn't require
touching the other modules.
"""
from __future__ import annotations

from ..core.models import Confidence, Finding, Target
from .base import BaseModule
from .username_enum import UsernameEnumModule


class SocialAggregatorModule(BaseModule):
    name = "social_aggregator"
    accepts = ("username",)

    def run(self, target: Target) -> list[Finding]:
        # Reuse username_enum's platform checks rather than duplicating HTTP calls.
        # In Stage 2+ this becomes a genuine correlation step over the shared
        # ScanResult rather than re-running another module inline.
        username_module = UsernameEnumModule(self.config, self.session)
        matches = username_module.run(target)

        if not matches:
            return []

        platforms = sorted({f.value for f in matches})
        return [
            Finding(
                module=self.name,
                category="public_footprint_summary",
                value=f"{len(platforms)} platform(s) with matching username",
                source="derived",
                confidence=Confidence.LIKELY,
                metadata={"platforms": platforms},
            )
        ]
