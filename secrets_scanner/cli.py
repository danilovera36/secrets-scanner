"""Command Line Interface for Secrets Scanner."""

import sys
import os
import json
import yaml
import click
from pathlib import Path
from typing import Optional

from .scanner import SecretScanner, SecretPattern, DEFAULT_PATTERNS


DEFAULT_CONFIG = {
    "extensions": [".env", ".yaml", ".yml", ".json", ".txt", ".config", ".ini"],
    "exclude_dirs": [".git", "node_modules", "venv", ".venv", "__pycache__"],
    "severity": "medium"
}


def load_config(config_path: Optional[str]) -> dict:
    """Load configuration from YAML file."""
    if config_path and os.path.exists(config_path):
        with open(config_path, 'r') as f:
            return yaml.safe_load(f) or DEFAULT_CONFIG
    return DEFAULT_CONFIG


def validate_output_format(ctx, param, value):
    """Validate output format."""
    if value not in ['text', 'json']:
        raise click.BadParameter("Format must be 'text' or 'json'")
    return value


@click.group()
@click.version_option(version="1.0.0")
def cli():
    """Secrets Scanner - Detect secrets and passwords in Git repositories."""
    pass


@cli.command()
@click.argument('path', type=click.Path(exists=True), default='.')
@click.option('--config', '-c', type=click.Path(exists=True), help='Configuration file (YAML)')
@click.option('--output', '-o', type=click.Path(), help='Output file (default: stdout)')
@click.option('--format', '-f', 'output_format', 
              type=click.Choice(['text', 'json']), default='text',
              help='Output format')
@click.option('--recursive/--no-recursive', default=True, help='Scan directories recursively')
@click.option('--verbose', '-v', is_flag=True, help='Verbose output')
@click.option('--stats', is_flag=True, help='Show statistics')
def scan(path, config, output, output_format, recursive, verbose, stats):
    """Scan a file or directory for secrets."""
    cfg = load_config(config)
    
    scanner = SecretScanner(
        patterns=DEFAULT_PATTERNS,
        extensions=cfg.get('extensions'),
        exclude_dirs=cfg.get('exclude_dirs')
    )
    
    path_obj = Path(path)
    if path_obj.is_file():
        matches = scanner.scan_file(path)
    else:
        matches = scanner.scan_directory(path, recursive=recursive)
    
    if verbose:
        click.echo(f"Scanned: {path}")
        click.echo(f"Matches found: {len(matches)}")
    
    if stats:
        stats_data = scanner.get_statistics(matches)
        stats_output = json.dumps(stats_data, indent=2)
        if output:
            with open(output, 'w') as f:
                f.write(stats_output)
        else:
            click.echo(stats_output)
        return
    
    if output_format == 'json':
        result = scanner.to_json(matches)
    else:
        result = scanner.to_text(matches)
    
    if output:
        with open(output, 'w') as f:
            f.write(result)
    else:
        click.echo(result)
    
    sys.exit(0 if len(matches) == 0 else 1)


@cli.command()
@click.option('--config', '-c', type=click.Path(), help='Configuration file path')
@click.option('--format', '-f', 'output_format',
              type=click.Choice(['text', 'json']), default='text',
              help='Output format')
def list_patterns(config, output_format):
    """List all available detection patterns."""
    cfg = load_config(config)
    scanner = SecretScanner(patterns=DEFAULT_PATTERNS)
    
    if output_format == 'json':
        patterns_data = [
            {
                "name": p.name,
                "severity": p.severity,
                "description": p.description,
                "extensions": p.extensions
            }
            for p in DEFAULT_PATTERNS
        ]
        click.echo(json.dumps(patterns_data, indent=2))
    else:
        click.echo("=== Available Detection Patterns ===\n")
        for p in DEFAULT_PATTERNS:
            click.echo(f"[{p.severity.upper()}] {p.name}")
            click.echo(f"  Description: {p.description}")
            click.echo(f"  Extensions: {', '.join(p.extensions)}")
            click.echo("")


@cli.command()
@click.argument('content')
@click.option('--format', '-f', 'output_format',
              type=click.Choice(['text', 'json']), default='text',
              help='Output format')
def check(content, output_format):
    """Check a string content for secrets."""
    scanner = SecretScanner()
    matches = scanner.scan_content(content, filename="stdin")
    
    if output_format == 'json':
        result = scanner.to_json(matches)
    else:
        result = scanner.to_text(matches)
    
    click.echo(result)
    sys.exit(0 if len(matches) == 0 else 1)


@cli.command()
@click.argument('path', type=click.Path())
@click.option('--force', is_flag=True, help='Overwrite existing file')
def init_config(path, force):
    """Initialize a configuration file."""
    if os.path.exists(path) and not force:
        click.echo(f"Error: {path} already exists. Use --force to overwrite.", err=True)
        sys.exit(1)
    
    config_content = """# Secrets Scanner Configuration

# File extensions to scan
extensions:
  - .env
  - .yaml
  - .yml
  - .json
  - .txt
  - .config
  - .ini
  - .cfg
  - .sh
  - .py

# Directories to exclude from scanning
exclude_dirs:
  - .git
  - .svn
  - node_modules
  - venv
  - .venv
  - __pycache__
  - .pytest_cache
  - dist
  - build

# Minimum severity level to report
severity: medium
"""
    with open(path, 'w') as f:
        f.write(config_content)
    
    click.echo(f"Configuration file created: {path}")


if __name__ == '__main__':
    cli()
