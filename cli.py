"""CLI entry point.

Usage:
    osint-recon scan --target example.com --kind domain --scope scope/authorization.yaml
    osint-recon scan --target jdoe --kind username --scope scope/authorization.yaml --modules username_enum,social_aggregator
    osint-recon list-modules
"""
from __future__ import annotations

import sys

import click

from .core.config import Config
from .core.logger import get_logger
from .core.models import Target
from .core.plugin_manager import PluginManager
from .core.scope import OutOfScopeError, Scope
from .output.report import EXPORTERS

logger = get_logger("osint_recon.cli")


@click.group()
def main():
    """OSINT recon tool for authorized security engagements."""
    pass


@main.command("list-modules")
@click.option("--config", "config_path", default=None, help="Path to config.yaml")
def list_modules(config_path):
    cfg = Config.load(config_path)
    pm = PluginManager(cfg)
    for name in pm.available_modules():
        state = "enabled" if cfg.module_enabled(name) else "disabled"
        click.echo(f"  {name} ({state})")


@main.command("scan")
@click.option("--target", required=True, help="The domain/username/email to scan")
@click.option(
    "--kind",
    required=True,
    type=click.Choice(["domain", "username", "email"]),
    help="What kind of target this is",
)
@click.option(
    "--scope",
    "scope_path",
    required=True,
    help="Path to the engagement scope/authorization YAML file",
)
@click.option("--config", "config_path", default=None, help="Path to config.yaml")
@click.option(
    "--modules",
    default=None,
    help="Comma-separated module list (default: all enabled modules)",
)
@click.option(
    "--out",
    default="report",
    help="Output file basename (without extension), default: 'report'",
)
@click.option(
    "--format",
    "formats",
    default="json,md",
    help="Comma-separated export formats: json,md,html",
)
def scan(target, kind, scope_path, config_path, modules, out, formats):
    cfg = Config.load(config_path)

    try:
        scope = Scope.load(scope_path)
        scope.check(target, kind)
    except (FileNotFoundError, ValueError, OutOfScopeError) as e:
        click.secho(f"Scope check failed: {e}", fg="red", err=True)
        sys.exit(1)

    click.echo(f"Scope OK — engagement '{scope.client}', authorized by {scope.authorized_by}")

    module_list = modules.split(",") if modules else None
    pm = PluginManager(cfg)
    result = pm.run(Target(raw=target, kind=kind), module_names=module_list)

    click.echo(
        f"\nScan complete: {len(result.findings)} finding(s), "
        f"{len(result.errors)} error(s)"
    )

    for fmt in formats.split(","):
        fmt = fmt.strip()
        exporter = EXPORTERS.get(fmt)
        if not exporter:
            click.secho(f"Unknown format: {fmt}", fg="yellow", err=True)
            continue
        path = f"{out}.{fmt}"
        exporter(result, path)
        click.echo(f"  wrote {path}")


if __name__ == "__main__":
    main()
