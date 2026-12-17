"""Allow ``python -m secops_audit``."""

from __future__ import annotations

import sys

from secops_audit.cli import main

if __name__ == "__main__":
    sys.exit(main())
