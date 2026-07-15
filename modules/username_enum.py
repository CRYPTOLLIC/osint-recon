"""Username enumeration: checks a curated list of platforms for a matching
profile URL. Uses HTTP status + simple body heuristics since many sites
return 200 for both valid and "not found" profile pages (soft 404s).

This list is intentionally small and easy to extend — add entries to
PLATFORMS rather than growing this file. Each entry can define a
`not_found_marker` string to detect soft-404 pages.
"""
from __future__ import annotations

from ..core.logger import get_logger
from ..core.models import Confidence, Finding, Target
from .base import BaseModule

logger = get_logger(__name__)

PLATFORMS = {
    "GitHub": {
        "url": "https://github.com/{u}",
        "not_found_marker": "Not Found",
    },
    "GitLab": {
        "url": "https://gitlab.com/{u}",
        "not_found_marker": "Page Not Found",
    },
    "Reddit": {
        "url": "https://www.reddit.com/user/{u}/about.json",
        "not_found_marker": '"error": 404',
    },
    "X (Twitter)": {
        "url": "https://x.com/{u}",
        "not_found_marker": None,  # heavily JS-rendered; status code only, low confidence
    },
    "Instagram": {
        "url": "https://www.instagram.com/{u}/",
        "not_found_marker": None,  # same caveat as X
    },
    "HackerNews": {
        "url": "https://news.ycombinator.com/user?id={u}",
        "not_found_marker": "No such user",
    },
    "Keybase": {
        "url": "https://keybase.io/{u}",
        "not_found_marker": "404",
    },
    "DockerHub": {
        "url": "https://hub.docker.com/v2/users/{u}/",
        "not_found_marker": '"detail"',
    },
}


class UsernameEnumModule(BaseModule):
    name = "username_enum"
    accepts = ("username",)

    def run(self, target: Target) -> list[Finding]:
        findings: list[Finding] = []
        for platform, spec in PLATFORMS.items():
            url = spec["url"].format(u=target.raw)
            try:
                resp = self.session.get(url, allow_redirects=True)
            except Exception as e:
                logger.info("%s check failed for %s: %s", platform, target.raw, e)
                continue

            if resp.status_code == 404:
                continue

            marker = spec.get("not_found_marker")
            confidence = Confidence.LIKELY
            if marker and marker in resp.text:
                continue
            elif marker is None:
                # No reliable not-found signal available (JS-rendered site) —
                # a 200 only weakly suggests existence, flag accordingly.
                confidence = Confidence.POSSIBLE

            if resp.status_code == 200:
                findings.append(
                    Finding(
                        module=self.name,
                        category="username_match",
                        value=platform,
                        source=url,
                        confidence=confidence,
                        metadata={"profile_url": url, "status_code": resp.status_code},
                    )
                )
        return findings
