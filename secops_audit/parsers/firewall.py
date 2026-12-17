"""Read-only firewall status parsers for UFW, nftables, and iptables."""

from __future__ import annotations

import re
from typing import Any, Optional

_JAIL_LIST = re.compile(r"Jail list:\s*(.*)$", re.IGNORECASE)
_BANNED = re.compile(r"Currently banned:\s*(\d+)", re.IGNORECASE)
_TOTAL_BANNED = re.compile(r"Total banned:\s*(\d+)", re.IGNORECASE)


def parse_ufw(text: Optional[str]) -> dict[str, Any]:
    if text is None:
        return {"available": False}
    active = False
    seen = False
    default = ""
    for line in text.splitlines():
        stripped = line.strip()
        lower = stripped.lower()
        if lower.startswith("status:"):
            seen = True
            active = "inactive" not in lower and "active" in lower
        elif lower.startswith("default:"):
            default = stripped.split(":", 1)[1].strip()
    incoming = "unknown"
    match = re.search(r"(deny|reject|allow|accept)\s*\(incoming\)", default, re.IGNORECASE)
    if match:
        word = match.group(1).lower()
        incoming = "deny" if word in {"deny", "reject"} else "allow"
    return {
        "available": seen or bool(text.strip()),
        "active": active,
        "incoming_default": incoming,
        "default": default,
    }


def parse_iptables(text: Optional[str]) -> dict[str, Any]:
    if text is None:
        return {"available": False}
    policy: dict[str, str] = {}
    rules = 0
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[0] == "-P":
            policy[parts[1].upper()] = parts[2].upper()
        elif parts and parts[0] in {"-A", "-I"}:
            rules += 1
    return {"available": True, "policy": policy, "rules": rules}


def parse_nft(text: Optional[str]) -> dict[str, Any]:
    if text is None:
        return {"available": False}
    lowered = text.lower()
    protected = "policy drop" in lowered or "policy reject" in lowered
    return {
        "available": True,
        "protected": protected,
        "empty": not text.strip(),
    }


def assess_firewall(
    ufw: dict[str, Any],
    nft: dict[str, Any],
    iptables: dict[str, Any],
    ip6tables: dict[str, Any],
) -> dict[str, Any]:
    """Pick one verdict from whichever firewall tools answered."""
    tools = []
    if ufw.get("available"):
        tools.append("ufw")
    if nft.get("available"):
        tools.append("nft")
    if iptables.get("available"):
        tools.append("iptables")
    if ip6tables.get("available"):
        tools.append("ip6tables")

    def result(status: str, severity: str, summary: str, remediation: str) -> dict[str, Any]:
        return {
            "status": status,
            "severity": severity,
            "summary": summary,
            "remediation": remediation,
            "details": {"tools": tools, "ufw": ufw, "nft": nft, "iptables": iptables, "ip6tables": ip6tables},
        }

    if not tools:
        return result(
            "skipped",
            "info",
            "No ufw, nft, or iptables command was available.",
            "Install or enable a host firewall, then re-run this check.",
        )

    if ufw.get("available") and ufw.get("active"):
        if ufw.get("incoming_default") == "allow":
            return result(
                "warn",
                "medium",
                "UFW is active but the default incoming policy is allow.",
                "Set the UFW incoming default to deny and allow only required ports.",
            )
        return result(
            "pass",
            "info",
            "UFW is active with a default-deny incoming policy.",
            "",
        )

    if nft.get("available") and nft.get("protected"):
        return result(
            "pass",
            "info",
            "nftables has a drop or reject policy.",
            "",
        )

    v4 = (iptables.get("policy") or {}).get("INPUT", "")
    v6 = (ip6tables.get("policy") or {}).get("INPUT", "")
    if v4 in {"DROP", "REJECT"} and (not ip6tables.get("available") or v6 in {"DROP", "REJECT", ""}):
        if ip6tables.get("available") and v6 not in {"DROP", "REJECT"}:
            return result(
                "warn",
                "medium",
                "IPv4 INPUT is default-deny but IPv6 INPUT is not.",
                "Apply the same default-deny policy to ip6tables.",
            )
        return result(
            "pass",
            "info",
            "iptables INPUT policy is default-deny.",
            "",
        )

    if ufw.get("available") and not ufw.get("active"):
        return result(
            "warn",
            "medium",
            "UFW is installed but inactive, and no other default-deny firewall was detected.",
            "Enable a default-deny host firewall and allow only required services.",
        )

    if (iptables.get("rules") or 0) > 0 or (nft.get("available") and not nft.get("empty")):
        return result(
            "warn",
            "medium",
            "Firewall rules exist, but no default-deny input policy was detected.",
            "Set the input policy to drop or reject and keep explicit allows.",
        )

    return result(
        "warn",
        "medium",
        "No default-deny host firewall was detected.",
        "Enable ufw, nftables, or iptables with a default-deny incoming policy.",
    )


def parse_fail2ban_status(text: str) -> list[str]:
    for line in text.splitlines():
        match = _JAIL_LIST.search(line.strip())
        if match:
            return [part.strip() for part in match.group(1).split(",") if part.strip()]
    return []


def parse_fail2ban_jail(text: str) -> dict[str, Optional[int]]:
    banned = _BANNED.search(text)
    total = _TOTAL_BANNED.search(text)
    return {
        "currently_banned": int(banned.group(1)) if banned else None,
        "total_banned": int(total.group(1)) if total else None,
    }
