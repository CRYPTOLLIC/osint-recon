"""Email intelligence: HaveIBeenPwned breach check (requires API key —
gracefully skips if not configured), MX record validation, and basic
local-part parsing useful for corp email-format inference during recon.
"""
from __future__ import annotations

import dns.resolver

from ..core.logger import get_logger
from ..core.models import Confidence, Finding, Target
from .base import BaseModule

logger = get_logger(__name__)

HIBP_BREACH_URL = "https://haveibeenpwned.com/api/v3/breachedaccount/{email}"


class EmailIntelModule(BaseModule):
    name = "email_intel"
    accepts = ("email",)

    def run(self, target: Target) -> list[Finding]:
        findings: list[Finding] = []
        findings.extend(self._mx_check(target))
        findings.extend(self._hibp_check(target))
        return findings

    def _mx_check(self, target: Target) -> list[Finding]:
        domain = target.raw.split("@")[-1]
        try:
            answers = dns.resolver.resolve(domain, "MX")
            mx_hosts = sorted(str(r.exchange).rstrip(".") for r in answers)
        except Exception as e:
            logger.info("MX lookup failed for %s: %s", domain, e)
            return []

        return [
            Finding(
                module=self.name,
                category="mx_records",
                value=", ".join(mx_hosts),
                source="dns",
                confidence=Confidence.CONFIRMED,
                metadata={"domain": domain},
            )
        ]

    def _hibp_check(self, target: Target) -> list[Finding]:
        api_key = self.config.get("api_keys.hibp")
        if not api_key:
            logger.info(
                "No HIBP API key configured (OSINT_HIBP_API_KEY); "
                "skipping breach check for %s",
                target.raw,
            )
            return []

        url = HIBP_BREACH_URL.format(email=target.raw)
        headers = {"hibp-api-key": api_key}
        try:
            resp = self.session.get(url, headers=headers, params={"truncateResponse": "false"})
        except Exception as e:
            logger.info("HIBP request failed for %s: %s", target.raw, e)
            return []

        if resp.status_code == 404:
            return []  # no breaches found
        if resp.status_code != 200:
            logger.info("HIBP returned %s for %s", resp.status_code, target.raw)
            return []

        findings = []
        for breach in resp.json():
            findings.append(
                Finding(
                    module=self.name,
                    category="breach",
                    value=breach.get("Name", "unknown"),
                    source="haveibeenpwned",
                    confidence=Confidence.CONFIRMED,
                    metadata={
                        "breach_date": breach.get("BreachDate"),
                        "data_classes": breach.get("DataClasses"),
                    },
                )
            )
        return findings
