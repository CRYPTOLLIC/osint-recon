"""Engagement scope enforcement.

This is the one piece of the codebase you should treat as non-optional.
Every scan must be checked against a loaded scope file before any module
runs. This is what separates "authorized pentest recon tool" from
"stalking script" as a matter of what the software actually does, not
just what the README says.
"""
from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from pathlib import Path

import yaml


class OutOfScopeError(Exception):
    pass


@dataclass
class Scope:
    client: str
    engagement_start: str
    engagement_end: str
    in_scope_domains: list[str] = field(default_factory=list)
    in_scope_handles: list[str] = field(default_factory=list)
    in_scope_emails: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    authorized_by: str = ""

    @classmethod
    def load(cls, path: str | Path) -> "Scope":
        p = Path(path)
        if not p.exists():
            raise FileNotFoundError(
                f"Scope file not found: {path}. Create one from "
                f"scope/authorization.yaml.example before running any scan."
            )
        with open(p, "r", encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}

        required = ["client", "engagement_start", "engagement_end", "authorized_by"]
        missing = [k for k in required if not data.get(k)]
        if missing:
            raise ValueError(
                f"Scope file {path} is missing required fields: {missing}. "
                f"A scan cannot run without documented authorization."
            )

        return cls(
            client=data["client"],
            engagement_start=data["engagement_start"],
            engagement_end=data["engagement_end"],
            in_scope_domains=data.get("in_scope_domains", []),
            in_scope_handles=data.get("in_scope_handles", []),
            in_scope_emails=data.get("in_scope_emails", []),
            out_of_scope=data.get("out_of_scope", []),
            authorized_by=data["authorized_by"],
        )

    def _matches_any(self, value: str, patterns: list[str]) -> bool:
        value = value.lower()
        return any(fnmatch.fnmatch(value, pat.lower()) for pat in patterns)

    def check(self, target_raw: str, target_kind: str) -> None:
        """Raises OutOfScopeError if the target isn't explicitly authorized."""
        if self._matches_any(target_raw, self.out_of_scope):
            raise OutOfScopeError(
                f"'{target_raw}' is explicitly listed as OUT OF SCOPE. Refusing to scan."
            )

        pool = {
            "domain": self.in_scope_domains,
            "handle": self.in_scope_handles,
            "username": self.in_scope_handles,
            "email": self.in_scope_emails,
        }.get(target_kind, [])

        if not self._matches_any(target_raw, pool):
            raise OutOfScopeError(
                f"'{target_raw}' ({target_kind}) is not listed in in-scope "
                f"targets for client '{self.client}'. Add it to the scope "
                f"file explicitly if this is intentional."
            )
