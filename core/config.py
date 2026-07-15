"""Configuration loading.

Precedence: environment variables > config.yaml > built-in defaults.
API keys should live in env vars in real use; config.yaml is for
non-secret settings (timeouts, rate limits, which modules are enabled).
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

DEFAULTS: dict[str, Any] = {
    "http": {
        "timeout_seconds": 10,
        "max_retries": 3,
        "requests_per_second": 2,  # shared soft rate limit per host
        "user_agent": "osint-recon/0.1 (authorized-engagement)",
    },
    "modules": {
        "domain_recon": {"enabled": True},
        "username_enum": {"enabled": True},
        "email_intel": {"enabled": True},
        "social_aggregator": {"enabled": True},
    },
    "api_keys": {
        "hibp": None,          # env: OSINT_HIBP_API_KEY
        "shodan": None,        # env: OSINT_SHODAN_API_KEY  (Stage 6)
        "securitytrails": None,  # env: OSINT_SECURITYTRAILS_API_KEY (Stage 6)
    },
}

_ENV_MAP = {
    "api_keys.hibp": "OSINT_HIBP_API_KEY",
    "api_keys.shodan": "OSINT_SHODAN_API_KEY",
    "api_keys.securitytrails": "OSINT_SECURITYTRAILS_API_KEY",
}


def _deep_merge(base: dict, override: dict) -> dict:
    out = dict(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def _set_path(d: dict, dotted: str, value: Any) -> None:
    parts = dotted.split(".")
    cur = d
    for p in parts[:-1]:
        cur = cur.setdefault(p, {})
    cur[parts[-1]] = value


@dataclass
class Config:
    data: dict[str, Any] = field(default_factory=lambda: dict(DEFAULTS))

    @classmethod
    def load(cls, path: str | Path | None = None) -> "Config":
        merged = dict(DEFAULTS)
        if path and Path(path).exists():
            with open(path, "r", encoding="utf-8") as fh:
                user_cfg = yaml.safe_load(fh) or {}
            merged = _deep_merge(merged, user_cfg)

        # Env vars always win, since that's where secrets should actually live.
        for dotted, env_name in _ENV_MAP.items():
            env_val = os.environ.get(env_name)
            if env_val:
                _set_path(merged, dotted, env_val)

        return cls(data=merged)

    def get(self, dotted_path: str, default: Any = None) -> Any:
        cur: Any = self.data
        for part in dotted_path.split("."):
            if not isinstance(cur, dict) or part not in cur:
                return default
            cur = cur[part]
        return cur

    def module_enabled(self, name: str) -> bool:
        return bool(self.get(f"modules.{name}.enabled", True))
