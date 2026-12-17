"""Listening ports, host firewall, fail2ban, and reverse SSH tunnels."""

from __future__ import annotations

from typing import Any

from secops_audit.checks.base import CheckModule, by_id, prefer, result, skipped
from secops_audit.config import dig
from secops_audit.facts import fail2ban, firewall, listeners
from secops_audit.models import CheckSpec
from secops_audit.parsers.firewall import assess_firewall

MODULE = "network_firewall"

SPECS = [
    CheckSpec("net.listeners", MODULE, "Inventory of listening TCP and UDP sockets.", min_profile="quick"),
    CheckSpec("net.unexpected_ports", MODULE, "Public or private listeners on unexpected ports.", min_profile="quick"),
    CheckSpec("net.firewall", MODULE, "UFW, nftables, or iptables default-deny posture.", root_recommended=True, min_profile="quick"),
    CheckSpec("net.fail2ban", MODULE, "fail2ban jails and whether sshd is covered when SSH is exposed.", root_recommended=True, min_profile="quick"),
    CheckSpec("net.reverse_tunnels", MODULE, "Configured reverse tunnels are up and bound to loopback.", min_profile="quick"),
]


class NetworkModule(CheckModule):
    name = MODULE
    description = "Listening sockets, firewall posture, fail2ban, and reverse-tunnel bind checks."

    def specs(self) -> list[CheckSpec]:
        return list(SPECS)

    def run(self, ctx: Any) -> list[Any]:
        active = by_id(self.active(ctx))
        found = listeners(ctx)
        out = []
        if "net.listeners" in active:
            out.append(_listeners(active["net.listeners"], found))
        if "net.unexpected_ports" in active:
            out.append(_unexpected(active["net.unexpected_ports"], ctx, found))
        if "net.firewall" in active:
            out.append(_firewall(active["net.firewall"], ctx))
        if "net.fail2ban" in active:
            out.append(_fail2ban(active["net.fail2ban"], ctx, found))
        if "net.reverse_tunnels" in active:
            out.append(_tunnels(active["net.reverse_tunnels"], ctx, found))
        return out


def _compact(items: list[dict[str, Any]], limit: int = 100) -> list[dict[str, Any]]:
    rows = []
    for item in items[:limit]:
        rows.append(
            {
                "proto": item.get("proto"),
                "address": item.get("address"),
                "port": item.get("port"),
                "exposure": item.get("exposure"),
                "process": item.get("process"),
                "pid": item.get("pid"),
            }
        )
    return rows


def _listeners(spec: CheckSpec, found: dict[str, Any]) -> Any:
    if not found["available"]:
        return skipped(spec, f"Listening sockets could not be collected: {found.get('error')}", "Install iproute2 so ss is available.")
    rows = found["listeners"]
    public = [row for row in rows if row.get("exposure") == "public"]
    return result(
        spec,
        "info",
        "info",
        f"{len(rows)} listening socket(s), {len(public)} bound to all interfaces.",
        {"listeners": _compact(rows), "truncated": len(rows) > 100},
    )


def _unexpected(spec: CheckSpec, ctx: Any, found: dict[str, Any]) -> Any:
    if not found["available"]:
        return skipped(spec, "Listening sockets were not available, so unexpected ports were not compared.")
    unexpected = {int(port) for port in dig(ctx.config, "network_firewall.unexpected_ports", []) or []}
    expected = {int(port) for port in dig(ctx.config, "network_firewall.expected_public_ports", []) or []}
    flag_unlisted = bool(dig(ctx.config, "network_firewall.flag_unlisted_public", False))
    bad = []
    for row in found["listeners"]:
        if row.get("exposure") == "loopback":
            continue
        port = int(row["port"])
        if port in unexpected:
            bad.append({**_compact([row])[0], "reason": "denylist"})
        elif flag_unlisted and row.get("exposure") == "public" and port not in expected:
            bad.append({**_compact([row])[0], "reason": "unlisted"})
    if any(item["reason"] == "denylist" for item in bad):
        denied = [item for item in bad if item["reason"] == "denylist"]
        public_denied = [item for item in denied if item["exposure"] == "public"]
        severity = "high" if public_denied else "medium"
        status = "fail" if public_denied else "warn"
        return result(spec, status, severity, f"{len(denied)} listener(s) are on the unexpected-port list.", {"listeners": bad[:50]}, "Stop the unexpected service or remove the port from network_firewall.unexpected_ports if it is intentional.")
    if bad:
        return result(spec, "warn", "medium", f"{len(bad)} public listener(s) are outside the expected port list.", {"listeners": bad[:50]}, "Add intentional ports to network_firewall.expected_public_ports or stop the service.")
    return result(spec, "pass", "info", "No configured unexpected ports are listening beyond loopback.", {"denylist": sorted(unexpected)})


def _firewall(spec: CheckSpec, ctx: Any) -> Any:
    snap = firewall(ctx)
    verdict = assess_firewall(snap["ufw"], snap["nft"], snap["iptables"], snap["ip6tables"])
    return result(spec, verdict["status"], verdict["severity"], verdict["summary"], verdict["details"], verdict["remediation"])


def _fail2ban(spec: CheckSpec, ctx: Any, found: dict[str, Any]) -> Any:
    state = fail2ban(ctx)
    if not state["available"]:
        return skipped(spec, state.get("error") or "fail2ban is not available.", "Install and enable fail2ban if this host accepts internet SSH or HTTP.")
    jails = state["jails"]
    names = [str(jail.get("name")) for jail in jails]
    public_ssh = False
    if found.get("available"):
        public_ssh = any(row.get("port") == 22 and row.get("exposure") != "loopback" and row.get("proto") == "tcp" for row in found["listeners"])
    details = {"jails": jails}
    if not names:
        return result(spec, "warn", "medium", "fail2ban is installed but has no jails.", details, "Enable at least an sshd jail.")
    if public_ssh and not any(name in {"sshd", "sshd-aggressive"} for name in names):
        return result(spec, "warn", "medium", "SSH is exposed and fail2ban has no sshd jail.", details, "Enable the sshd jail or an equivalent ban policy.")
    banned = sum(int(jail.get("currently_banned") or 0) for jail in jails)
    return result(spec, "pass", "info", f"fail2ban is active with {len(names)} jail(s); {banned} currently banned.", details)


def _tunnels(spec: CheckSpec, ctx: Any, found: dict[str, Any]) -> Any:
    tunnels = dig(ctx.config, "network_firewall.reverse_tunnels", []) or []
    if not tunnels:
        return result(spec, "pass", "info", "No reverse tunnels are configured.", {"tunnels": []})
    if not found["available"]:
        return skipped(spec, "Listening sockets were not available, so reverse tunnels could not be checked.")
    rows = []
    status, severity = "pass", "info"
    remediation = ""
    for tunnel in tunnels:
        if not isinstance(tunnel, dict):
            continue
        name = str(tunnel.get("name") or tunnel.get("port"))
        try:
            port = int(tunnel.get("port"))
        except (TypeError, ValueError):
            rows.append({"name": name, "error": "invalid port"})
            status, severity = prefer(status, severity, "fail", "high")
            continue
        matches = [item for item in found["listeners"] if int(item.get("port") or -1) == port and item.get("proto") == "tcp"]
        loopback = [item for item in matches if item.get("exposure") == "loopback"]
        exposed = [item for item in matches if item.get("exposure") != "loopback"]
        row = {"name": name, "port": port, "listeners": _compact(matches, 10)}
        rows.append(row)
        if not matches:
            status, severity = prefer(status, severity, "fail", "high")
            row["error"] = "not listening"
            remediation = "Restore the reverse tunnel and confirm it is bound to 127.0.0.1."
        elif exposed:
            status, severity = prefer(status, severity, "fail", "critical")
            row["error"] = "not loopback"
            remediation = "Rebind the reverse tunnel to 127.0.0.1. A wildcard bind exposes the tunneled port."
        elif not loopback:
            status, severity = prefer(status, severity, "fail", "high")
            row["error"] = "unexpected bind"
    if status == "pass":
        return result(spec, "pass", "info", f"{len(rows)} reverse tunnel(s) are listening on loopback.", {"tunnels": rows})
    down = [row["name"] for row in rows if row.get("error")]
    return result(spec, status, severity, f"Reverse tunnel check failed for {', '.join(str(name) for name in down)}.", {"tunnels": rows}, remediation)
