"""Optional direct-origin HTTP, TLS expiry, and TCP port probes."""

from __future__ import annotations

import ipaddress
from typing import Any, Optional

from secops_audit.checks.base import CheckModule, by_id, prefer, result, skipped
from secops_audit.config import dig, threshold
from secops_audit.models import CheckSpec

MODULE = "origin_exposure"

SPECS = [
    CheckSpec("origin.direct_http", MODULE, "Configured origin IPs do not serve the site hostname directly.", min_profile="standard"),
    CheckSpec("origin.tls_expiry", MODULE, "TLS certificates are valid and not near expiry.", min_profile="standard"),
    CheckSpec("origin.port_probes", MODULE, "Configured external ports are closed when they should be.", min_profile="standard"),
]


def _timeout(ctx: Any) -> float:
    try:
        value = float(dig(ctx.config, "origin_exposure.timeout", 5) or 5)
    except (TypeError, ValueError):
        value = 5.0
    return min(30.0, max(1.0, value))


def _safe_host(value: str) -> bool:
    if not value or any(char.isspace() or char in "\r\n\x00" for char in value):
        return False
    return True


class OriginModule(CheckModule):
    name = MODULE
    description = "Direct origin bypass, TLS certificate lifetime, and expected-closed ports."

    def specs(self) -> list[CheckSpec]:
        return list(SPECS)

    def run(self, ctx: Any) -> list[Any]:
        active = by_id(self.active(ctx))
        out = []
        if "origin.direct_http" in active:
            out.append(_direct(active["origin.direct_http"], ctx))
        if "origin.tls_expiry" in active:
            out.append(_tls(active["origin.tls_expiry"], ctx))
        if "origin.port_probes" in active:
            out.append(_ports(active["origin.port_probes"], ctx))
        return out


def _direct(spec: CheckSpec, ctx: Any) -> Any:
    origins = dig(ctx.config, "origin_exposure.origins", []) or []
    if not origins:
        return skipped(spec, "No origin targets are configured.", "Add origin_exposure.origins to test whether a CDN origin answers directly.")
    timeout = _timeout(ctx)
    rows = []
    status, severity = "pass", "info"
    remediation = ""
    for origin in origins:
        if not isinstance(origin, dict):
            continue
        name = str(origin.get("name") or origin.get("hostname") or origin.get("ip"))
        ip = str(origin.get("ip") or "")
        hostname = str(origin.get("hostname") or "")
        expect_blocked = bool(origin.get("expect_blocked", True))
        row: dict[str, Any] = {"name": name, "ip": ip, "hostname": hostname, "expect_blocked": expect_blocked}
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            row["error"] = "invalid ip"
            status, severity = prefer(status, severity, "fail", "high")
            rows.append(row)
            continue
        if not _safe_host(hostname):
            row["error"] = "invalid hostname"
            status, severity = prefer(status, severity, "fail", "high")
            rows.append(row)
            continue
        probes = {}
        http_port = origin.get("http_port") if "http_port" in origin else None
        https_port = origin.get("https_port") if "https_port" in origin else None
        if http_port:
            http = ctx.netprobe.http(ip, int(http_port), hostname, False, timeout, hostname)
            probes["http"] = {"port": int(http_port), **http}
            status, severity, remediation = _apply_http(status, severity, remediation, http, expect_blocked, name)
        if https_port:
            tls = ctx.netprobe.tls(ip, int(https_port), timeout, server_hostname=hostname, now=ctx.now)
            probes["https"] = {"port": int(https_port), "reachable": tls.get("reachable"), "validated": tls.get("validated"), "error": tls.get("error"), "days_remaining": tls.get("days_remaining")}
            status, severity, remediation = _apply_tls_origin(status, severity, remediation, tls, expect_blocked, name)
        row["probes"] = probes
        rows.append(row)
    if not rows:
        return skipped(spec, "Origin entries were empty.")
    if status == "pass":
        summary = f"{len(rows)} origin target(s) matched the expected reachability."
    else:
        summary = "At least one origin target did not match the expected reachability."
    return result(spec, status, severity, summary, {"origins": rows}, remediation)


def _apply_http(status: str, severity: str, remediation: str, http: dict[str, Any], expect_blocked: bool, name: str) -> tuple[str, str, str]:
    reachable = bool(http.get("reachable"))
    code = http.get("status")
    if expect_blocked and not reachable:
        return status, severity, remediation
    if expect_blocked and reachable and isinstance(code, int) and code < 400:
        return prefer(status, severity, "fail", "high") + (remediation or f"{name} answered HTTP {code} on the origin IP. Restrict the origin to the CDN.",)
    if expect_blocked and reachable:
        return prefer(status, severity, "warn", "medium") + (remediation or f"{name} accepted a direct HTTP connection. Limit origin access to the CDN.",)
    if not expect_blocked and not reachable:
        return prefer(status, severity, "fail", "high") + (remediation or f"{name} was expected to answer and did not.",)
    return status, severity, remediation


def _apply_tls_origin(status: str, severity: str, remediation: str, tls: dict[str, Any], expect_blocked: bool, name: str) -> tuple[str, str, str]:
    if expect_blocked and tls.get("validated"):
        return prefer(status, severity, "fail", "high") + (remediation or f"{name} presented a valid certificate on the origin IP. Allow only CDN source addresses.",)
    if expect_blocked and tls.get("reachable") and not tls.get("validated"):
        return prefer(status, severity, "warn", "medium") + (remediation or f"{name} answered TLS on the origin IP.",)
    if not expect_blocked and not tls.get("reachable"):
        return prefer(status, severity, "fail", "high") + (remediation or f"{name} TLS was expected to answer.",)
    return status, severity, remediation


def _tls(spec: CheckSpec, ctx: Any) -> Any:
    hosts = dig(ctx.config, "origin_exposure.tls_hosts", []) or []
    if not hosts:
        return skipped(spec, "No TLS hosts are configured.", "Add origin_exposure.tls_hosts to track certificate expiry.")
    timeout = _timeout(ctx)
    default_min = _number(threshold(ctx.config, "tls_min_days", 14), 14)
    crit_days = _number(threshold(ctx.config, "tls_crit_days", 3), 3)
    rows = []
    status, severity = "pass", "info"
    remediation = ""
    for item in hosts:
        if isinstance(item, str):
            item = {"host": item}
        if not isinstance(item, dict):
            continue
        host = str(item.get("host") or "")
        port = int(item.get("port") or 443)
        min_days = _number(item.get("min_days", default_min), default_min)
        if not _safe_host(host):
            rows.append({"host": host, "error": "invalid host"})
            status, severity = prefer(status, severity, "fail", "high")
            continue
        probed = ctx.netprobe.tls(host, port, timeout, server_hostname=host, now=ctx.now)
        days = probed.get("days_remaining")
        row = {"host": host, "port": port, "days_remaining": days, "not_after": probed.get("not_after"), "subject": probed.get("subject"), "error": probed.get("error")}
        rows.append(row)
        if not probed.get("reachable") or not probed.get("validated"):
            status, severity = prefer(status, severity, "fail", "high")
            remediation = remediation or f"Restore a valid certificate for {host}."
        elif isinstance(days, (int, float)) and days < 0:
            status, severity = prefer(status, severity, "fail", "critical")
            remediation = remediation or f"Renew the expired certificate for {host}."
        elif isinstance(days, (int, float)) and days < crit_days:
            status, severity = prefer(status, severity, "fail", "high")
            remediation = remediation or f"Renew the certificate for {host} immediately."
        elif isinstance(days, (int, float)) and days < min_days:
            status, severity = prefer(status, severity, "warn", "medium")
            remediation = remediation or f"Renew the certificate for {host} before it drops under {min_days:.0f} days."
    if status == "pass":
        summary = f"{len(rows)} TLS endpoint(s) are inside the expiry window."
    else:
        summary = "A TLS endpoint is expiring, expired, or not validating."
    return result(spec, status, severity, summary, {"hosts": rows}, remediation)


def _ports(spec: CheckSpec, ctx: Any) -> Any:
    probes = dig(ctx.config, "origin_exposure.port_probes", []) or []
    if not probes:
        return skipped(spec, "No external port probes are configured.")
    timeout = _timeout(ctx)
    rows = []
    status, severity = "pass", "info"
    remediation = ""
    for item in probes:
        if not isinstance(item, dict):
            continue
        ip = str(item.get("ip") or "")
        expect_closed = bool(item.get("expect_closed", True))
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            rows.append({"ip": ip, "error": "invalid ip"})
            status, severity = prefer(status, severity, "fail", "high")
            continue
        for port in item.get("ports") or []:
            try:
                port_num = int(port)
            except (TypeError, ValueError):
                continue
            if not 1 <= port_num <= 65535:
                continue
            probed = ctx.netprobe.tcp(ip, port_num, timeout)
            row = {"ip": ip, "port": port_num, "reachable": probed.get("reachable"), "expect_closed": expect_closed, "error": probed.get("error")}
            rows.append(row)
            if expect_closed and probed.get("reachable"):
                status, severity = prefer(status, severity, "fail", "high")
                remediation = remediation or f"Close {ip}:{port_num} or remove it from the expected-closed list."
            if not expect_closed and not probed.get("reachable"):
                status, severity = prefer(status, severity, "warn", "medium")
                remediation = remediation or f"{ip}:{port_num} was expected to be open."
    if status == "pass":
        summary = f"{len(rows)} port probe(s) matched expectations."
    else:
        summary = "A configured port probe did not match expectations."
    return result(spec, status, severity, summary, {"probes": rows}, remediation)


def _number(value: Any, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return float(default)
