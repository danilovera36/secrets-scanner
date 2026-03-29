"""Secrets Scanner - Detect secrets and passwords in Git repositories."""

from .scanner import SecretScanner
from .cli import cli

__version__ = "1.0.0"
__all__ = ["SecretScanner", "cli"]
