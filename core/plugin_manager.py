"""Discovers BaseModule subclasses and runs the ones applicable to a given
target. Adding a new module = drop a file in modules/ that subclasses
BaseModule; no registration step needed beyond adding it to MODULE_REGISTRY
below (kept explicit rather than fully dynamic import-scanning, so a rogue
or half-finished module file can't silently get executed against a live
target during an engagement).
"""
from __future__ import annotations

from .config import Config
from .logger import get_logger
from .models import ScanResult, Target
from .session import RateLimitedSession

logger = get_logger(__name__)


def _load_registry():
    from ..modules.domain_recon import DomainReconModule
    from ..modules.email_intel import EmailIntelModule
    from ..modules.social_aggregator import SocialAggregatorModule
    from ..modules.username_enum import UsernameEnumModule

    return {
        "domain_recon": DomainReconModule,
        "username_enum": UsernameEnumModule,
        "email_intel": EmailIntelModule,
        "social_aggregator": SocialAggregatorModule,
    }


class PluginManager:
    def __init__(self, config: Config):
        self.config = config
        self.session = RateLimitedSession(config)
        self.registry = _load_registry()

    def available_modules(self) -> list[str]:
        return list(self.registry.keys())

    def run(self, target: Target, module_names: list[str] | None = None) -> ScanResult:
        result = ScanResult(target=target)
        names = module_names or self.available_modules()

        for name in names:
            if name not in self.registry:
                result.errors.append(f"Unknown module: {name}")
                continue
            if not self.config.module_enabled(name):
                logger.info("Module %s disabled in config, skipping", name)
                continue

            module_cls = self.registry[name]
            module = module_cls(self.config, self.session)

            if not module.supports(target):
                logger.debug(
                    "Module %s does not accept target kind '%s', skipping",
                    name, target.kind,
                )
                continue

            logger.info("Running module %s against %s", name, target.raw)
            try:
                findings = module.run(target)
                result.add(findings)
                logger.info("Module %s produced %d finding(s)", name, len(findings))
            except Exception as e:
                logger.error("Module %s raised an unhandled error: %s", name, e)
                result.errors.append(f"{name}: {e}")

        from datetime import datetime, timezone
        result.finished_at = datetime.now(timezone.utc).isoformat()
        return result
