"""Domain recon: WHOIS, core DNS records, and passive subdomain enumeration
via certificate transparency logs (crt.sh) — no active brute forcing, which
keeps this module quiet and within typical pentest RoE for passive recon.
"""
from __future__ import annotations

import json

import dns.resolver

try:
    import whois as pywhois
except ImportError:  # pragma: no cover
    pywhois = None

from ..core.logger import get_logger
from ..core.models import Confidence, Finding, Target
from .base import BaseModule

logger = get_logger(__name__)

DNS_RECORD_TYPES = ["A", "AAAA", "MX", "TXT", "NS", "CNAME"]


class DomainReconModule(BaseModule):
    name = "domain_recon"
    accepts = ("domain",)

    def run(self, target: Target) -> list[Finding]:
        findings: list[Finding] = []
        findings.extend(self._whois(target))
        findings.extend(self._dns_records(target))
        findings.extend(self._subdomains_crtsh(target))
        return findings

    def _whois(self, target: Target) -> list[Finding]:
        if pywhois is None:
            logger.warning("python-whois not installed; skipping WHOIS lookup")
            return []
        try:
            w = pywhois.whois(target.raw)
        except Exception as e:
            logger.info("WHOIS lookup failed for %s: %s", target.raw, e)
            return []

        out = []
        if w and w.get("registrar"):
            out.append(
                Finding(
                    module=self.name,
                    category="whois_registrar",
                    value=str(w.get("registrar")),
                    source="whois",
                    confidence=Confidence.CONFIRMED,
                    metadata={
                        "creation_date": str(w.get("creation_date")),
                        "expiration_date": str(w.get("expiration_date")),
                        "name_servers": w.get("name_servers"),
                    },
                )
            )
        return out

    def _dns_records(self, target: Target) -> list[Finding]:
        out = []
        resolver = dns.resolver.Resolver()
        resolver.timeout = self.config.get("http.timeout_seconds", 10)
        resolver.lifetime = resolver.timeout

        for rtype in DNS_RECORD_TYPES:
            try:
                answers = resolver.resolve(target.raw, rtype)
                for rdata in answers:
                    out.append(
                        Finding(
                            module=self.name,
                            category=f"dns_{rtype.lower()}",
                            value=str(rdata).rstrip("."),
                            source="dns",
                            confidence=Confidence.CONFIRMED,
                        )
                    )
            except (
                dns.resolver.NoAnswer,
                dns.resolver.NXDOMAIN,
                dns.resolver.NoNameservers,
                dns.exception.Timeout,
            ):
                continue
            except Exception as e:
                logger.info("DNS %s lookup failed for %s: %s", rtype, target.raw, e)
        return out

    def _subdomains_crtsh(self, target: Target) -> list[Finding]:
        """Passive subdomain enum via crt.sh certificate transparency search.
        No requests are sent to the target itself."""
        out = []
        url = f"https://crt.sh/?q=%25.{target.raw}&output=json"
        try:
            resp = self.session.get(url)
            if resp.status_code != 200 or not resp.text.strip():
                return []
            entries = json.loads(resp.text)
        except Exception as e:
            logger.info("crt.sh lookup failed for %s: %s", target.raw, e)
            return []

        seen = set()
        for entry in entries:
            name_value = entry.get("name_value", "")
            for name in name_value.split("\n"):
                name = name.strip().lower()
                if name and name not in seen and target.raw in name:
                    seen.add(name)
                    out.append(
                        Finding(
                            module=self.name,
                            category="subdomain",
                            value=name,
                            source="crt.sh",
                            confidence=Confidence.LIKELY,
                            metadata={"issuer": entry.get("issuer_name")},
                        )
                    )
        return out
