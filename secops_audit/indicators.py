"""Conservative detection patterns for commands, crontabs, and units.

These are defensive indicators. They are matched against observed command
lines and file contents; they are not exploit instructions.
"""

from __future__ import annotations

import re
from typing import Any, Iterable, Optional

SUSPICIOUS_COMMANDS: list[dict[str, str]] = [
    {
        "id": "pipe-shell",
        "pattern": r"(?i)(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:ba)?sh\b",
        "severity": "high",
        "description": "Download piped into a shell",
    },
    {
        "id": "base64-exec",
        "pattern": r"(?i)base64\b[^\n]{0,120}(?:-d|--decode)[^\n]{0,80}\|\s*(?:ba)?sh\b",
        "severity": "high",
        "description": "Base64 decode piped into a shell",
    },
    {
        "id": "dev-tcp",
        "pattern": r"/dev/tcp/",
        "severity": "high",
        "description": "Bash network redirect",
    },
    {
        "id": "nc-exec",
        "pattern": r"(?i)(?:^|\s)(?:nc|ncat|netcat)\b[^\n]{0,120}\s-e\s",
        "severity": "high",
        "description": "Netcat execute switch",
    },
    {
        "id": "python-socket",
        "pattern": r"(?i)python[0-9.]*\s+-c\s+.{0,200}(?:socket|subprocess|pty\.spawn)",
        "severity": "high",
        "description": "Python one-liner using sockets or a pty",
    },
    {
        "id": "interactive-shell",
        "pattern": r"(?i)(?:^|\s)(?:bash|sh)\s+-i\b",
        "severity": "high",
        "description": "Interactive shell flag often used by reverse shells",
    },
    {
        "id": "miner-name",
        "pattern": r"(?i)\b(?:xmrig|kdevtmpfsi|kinsing|minerd)\b",
        "severity": "critical",
        "description": "Known miner or botnet name",
    },
    {
        "id": "stratum",
        "pattern": r"(?i)stratum\+tcp://",
        "severity": "critical",
        "description": "Mining pool endpoint",
    },
]

ROOTKIT_MODULES = {
    "diamorphine",
    "reptile",
    "suterusu",
    "adore",
    "knark",
    "enyelkm",
}

_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def compile_patterns(patterns: Iterable[dict[str, str]]) -> tuple[list[dict[str, Any]], list[str]]:
    compiled: list[dict[str, Any]] = []
    errors: list[str] = []
    for item in patterns:
        ident = item.get("id") or "custom"
        pattern = item.get("pattern") or ""
        if len(pattern) > 500:
            errors.append(f"{ident}: pattern is longer than 500 characters")
            continue
        try:
            regex = re.compile(pattern)
        except re.error as exc:
            errors.append(f"{ident}: {exc}")
            continue
        compiled.append({**item, "regex": regex})
    return compiled, errors


def match_text(
    text: str,
    patterns: Iterable[dict[str, Any]],
    *,
    ignore: Optional[set[str]] = None,
    limit: int = 20,
) -> list[dict[str, str]]:
    skipped = ignore or set()
    found: list[dict[str, str]] = []
    sample = text[:8000]
    for item in patterns:
        ident = str(item.get("id") or "custom")
        if ident in skipped:
            continue
        regex = item.get("regex")
        if regex is None:
            continue
        hit = regex.search(sample)
        if not hit:
            continue
        found.append(
            {
                "id": ident,
                "severity": str(item.get("severity") or "high"),
                "description": str(item.get("description") or ident),
                "snippet": hit.group(0)[:120],
            }
        )
        if len(found) >= limit:
            break
    found.sort(key=lambda item: (-_RANK.get(item["severity"], 0), item["id"]))
    return found


def worst_match(matches: list[dict[str, str]]) -> Optional[str]:
    if not matches:
        return None
    return max(matches, key=lambda item: _RANK.get(item["severity"], 0))["severity"]
