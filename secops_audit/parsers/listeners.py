"""Parse ``ss`` listening sockets and classify who can reach them."""

from __future__ import annotations

import ipaddress
import re
from typing import Optional

_LINE = re.compile(
    r"^(?P<netid>\S+)\s+(?P<state>\S+)\s+\d+\s+\d+\s+(?P<local>\S+)\s+(?P<peer>\S+)(?:\s+(?P<proc>.*))?$"
)
_PROC = re.compile(r'\("([^"]+)",pid=(\d+)')


def parse_endpoint(address: str) -> Optional[tuple[str, int]]:
    if address.startswith("["):
        host, _, rest = address[1:].partition("]")
        host = host.split("%", 1)[0]
        port_text = rest[1:] if rest.startswith(":") else ""
    else:
        if ":" not in address:
            return None
        host, port_text = address.rsplit(":", 1)
    host = host.strip("[]")
    try:
        port = int(port_text)
    except ValueError:
        return None
    if not 0 <= port <= 65535:
        return None
    return host, port


def classify_address(host: str) -> str:
    """Return ``loopback``, ``private``, or ``public`` (wildcards count as public)."""
    lowered = host.lower().strip("[]")
    if lowered in {"*", "0.0.0.0", "::", ""}:
        return "public"
    try:
        ip = ipaddress.ip_address(lowered)
    except ValueError:
        return "public"
    if ip.is_unspecified:
        return "public"
    if ip.is_loopback:
        return "loopback"
    if ip.is_private or ip.is_link_local:
        return "private"
    return "public"


def parse_ss(text: str) -> list[dict[str, object]]:
    listeners: list[dict[str, object]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        lowered = line.lower()
        if lowered.startswith("netid") or lowered.startswith("state "):
            continue
        match = _LINE.match(line)
        if not match:
            continue
        proto_raw = match.group("netid").lower()
        state = match.group("state").upper()
        if proto_raw.startswith("tcp"):
            if state != "LISTEN":
                continue
            proto = "tcp"
        elif proto_raw.startswith("udp"):
            if state not in {"UNCONN", "LISTEN"}:
                continue
            proto = "udp"
        else:
            continue
        endpoint = parse_endpoint(match.group("local"))
        if endpoint is None:
            continue
        host, port = endpoint
        process = None
        pid = None
        proc = match.group("proc") or ""
        found = _PROC.search(proc)
        if found:
            process = found.group(1)
            pid = int(found.group(2))
        listeners.append(
            {
                "proto": proto,
                "address": host,
                "port": port,
                "exposure": classify_address(host),
                "process": process,
                "pid": pid,
            }
        )
    return listeners
