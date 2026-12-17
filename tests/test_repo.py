"""Public-repo hygiene: placeholders, no shell execution, no personal data."""

from __future__ import annotations

import ipaddress
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv"}


def _allowed(text: str) -> bool:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_unspecified or ip.is_private or ip.is_link_local or ip.is_multicast:
        return True
    if ip in ipaddress.ip_network("192.0.2.0/24"):
        return True
    if ip in ipaddress.ip_network("198.51.100.0/24"):
        return True
    if ip in ipaddress.ip_network("203.0.113.0/24"):
        return True
    if ip == ipaddress.ip_address("169.254.169.254"):
        return True
    if ip == ipaddress.ip_address("255.255.255.255"):
        return True
    return False


class RepoTests(unittest.TestCase):
    def test_addresses_are_documentation_ranges(self) -> None:
        bad = []
        for path in ROOT.rglob("*"):
            if not path.is_file() or any(part in SKIP_DIRS for part in path.parts):
                continue
            if path.suffix not in {".py", ".md", ".json", ".toml", ".yml", ".yaml", ".cron", ".txt", ""}:
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            for match in IPV4.findall(text):
                if not _allowed(match):
                    bad.append(f"{path.relative_to(ROOT)}:{match}")
        self.assertEqual(bad, [])

    def test_no_shell_and_no_identity(self) -> None:
        for path in (ROOT / "secops_audit").rglob("*.py"):
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("shell=True", text, path.name)
            self.assertNotIn("os.system", text, path.name)
            if "exec(" in text:
                self.assertEqual(path.name, "remote.py")


if __name__ == "__main__":
    unittest.main()
