"""User-facing usage errors. These map to process exit code 3."""

from __future__ import annotations


class UsageError(Exception):
    """Invalid flags, config, or paths. The audit did not run."""
