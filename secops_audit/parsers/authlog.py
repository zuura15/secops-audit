"""Parse SSH and sudo messages from syslog, journal, or auth files."""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Optional

_MONTHS = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}
_SYSLOG = re.compile(
    r"^(?P<mon>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})"
)
_ISO_PREFIX = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)
_ACCEPTED = re.compile(
    r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port \d+(?: ssh2)?"
    r"(?:: (?P<key>.*?))?(?:\s+\[preauth\])?\s*$"
)
_FAILED = re.compile(
    r"Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)"
)
_INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)")
_SUDO = re.compile(r"sudo(?:\[\d+\])?:\s+(?P<user>[^\s:]+)\s+:\s+.*\bCOMMAND=(?P<command>.+)$")

LOOPBACK = {"127.0.0.1", "::1", "localhost"}


def parse_syslog_timestamp(line: str, now: datetime) -> Optional[datetime]:
    """Parse a leading syslog or ISO timestamp. Naive syslog stamps are read as UTC."""
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    iso = _ISO_PREFIX.match(line)
    if iso:
        text = iso.group("iso").replace("Z", "+00:00").replace(" ", "T")
        if re.search(r"[+-]\d{4}$", text):
            text = text[:-2] + ":" + text[-2:]
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            parsed = None
        if parsed is not None:
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
    match = _SYSLOG.match(line)
    if not match:
        return None
    hour, minute, second = (int(part) for part in match.group("time").split(":"))
    try:
        parsed = datetime(
            now.year,
            _MONTHS[match.group("mon")],
            int(match.group("day")),
            hour,
            minute,
            second,
            tzinfo=timezone.utc,
        )
    except ValueError:
        return None
    if parsed > now + timedelta(days=2):
        try:
            parsed = parsed.replace(year=parsed.year - 1)
        except ValueError:
            return None
    return parsed


def parse_auth_line(line: str, now: datetime) -> Optional[dict[str, object]]:
    text = line.rstrip("\n")
    if not text.strip():
        return None
    moment = parse_syslog_timestamp(text, now)
    accepted = _ACCEPTED.search(text)
    if accepted:
        return {
            "kind": "accepted",
            "user": accepted.group("user"),
            "ip": accepted.group("ip"),
            "method": accepted.group("method"),
            "key": (accepted.group("key") or "").strip(),
            "command": "",
            "ts": moment,
        }
    failed = _FAILED.search(text)
    if failed:
        return {
            "kind": "failed",
            "user": failed.group("user"),
            "ip": failed.group("ip"),
            "method": failed.group("method"),
            "key": "",
            "command": "",
            "ts": moment,
        }
    invalid = _INVALID.search(text)
    if invalid and "Failed " not in text:
        return {
            "kind": "failed",
            "user": invalid.group("user"),
            "ip": invalid.group("ip"),
            "method": "invalid-user",
            "key": "",
            "command": "",
            "ts": moment,
        }
    sudo = _SUDO.search(text)
    if sudo:
        return {
            "kind": "sudo",
            "user": sudo.group("user"),
            "ip": "",
            "method": "",
            "key": "",
            "command": sudo.group("command").strip(),
            "ts": moment,
        }
    return None


def parse_auth_text(text: str, now: datetime, window_hours: Optional[float] = None) -> list[dict[str, object]]:
    events: list[dict[str, object]] = []
    cutoff = None
    if window_hours is not None:
        anchor = now if now.tzinfo else now.replace(tzinfo=timezone.utc)
        cutoff = anchor - timedelta(hours=window_hours)
    for line in text.splitlines():
        event = parse_auth_line(line, now)
        if event is None:
            continue
        moment = event.get("ts")
        if cutoff is not None and isinstance(moment, datetime) and moment < cutoff:
            continue
        events.append(event)
    return events


def is_loopback(ip: str) -> bool:
    return ip.lower() in LOOPBACK or ip.startswith("127.")
