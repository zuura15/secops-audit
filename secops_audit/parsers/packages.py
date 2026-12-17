"""Package inventory and pending-update parsers."""

from __future__ import annotations

import re
from typing import Any, Optional

_UPDATES = re.compile(r"(\d+)\s+updates can be applied immediately", re.IGNORECASE)
_SECURITY = re.compile(
    r"(\d+)\s+of these updates (?:is|are)(?: a)? .*security",
    re.IGNORECASE,
)
_APT_SUMMARY = re.compile(r"^(\d+)\s+upgraded,", re.MULTILINE)


def parse_dpkg_query(text: str) -> dict[str, str]:
    packages: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if "\t" in line:
            name, version = line.split("\t", 1)
        else:
            parts = line.split()
            if len(parts) < 2:
                continue
            name, version = parts[0], parts[1]
        name = name.strip()
        version = version.strip()
        if name:
            packages[name] = version
    return packages


def parse_updates_available(text: str) -> dict[str, int]:
    updates = _UPDATES.search(text or "")
    security = _SECURITY.search(text or "")
    return {
        "upgraded": int(updates.group(1)) if updates else 0,
        "security": int(security.group(1)) if security else 0,
    }


def parse_apt_simulation(text: str) -> dict[str, Any]:
    summary = _APT_SUMMARY.search(text or "")
    installed = [line for line in (text or "").splitlines() if line.startswith("Inst ")]
    upgraded = int(summary.group(1)) if summary else len(installed)
    security = 0
    names: list[str] = []
    for line in installed:
        parts = line.split()
        name = parts[1] if len(parts) > 1 else ""
        if "security" in line.lower():
            security += 1
            if name:
                names.append(name)
    return {"upgraded": upgraded, "security": security, "security_packages": names}


def parse_reboot_packages(text: Optional[str]) -> list[str]:
    if not text:
        return []
    return [line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")]
