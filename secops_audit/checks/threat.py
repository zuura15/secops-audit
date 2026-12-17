"""Match a local threat-intel file against packages, processes, ports, and logs."""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Optional

from secops_audit.checks.base import CheckModule, by_id, result, skipped
from secops_audit.config import dig
from secops_audit.facts import accounts, auth_events, listeners, packages, processes
from secops_audit.models import SEVERITY_RANK, CheckSpec
from secops_audit.versions import version_eq, version_lt

MODULE = "threat_intel"

SPECS = [
    CheckSpec("intel.feed", MODULE, "Threat-intel file loaded.", min_profile="quick"),
    CheckSpec("intel.packages", MODULE, "Installed packages matched against version rules.", min_profile="quick"),
    CheckSpec("intel.processes", MODULE, "Running processes matched against process indicators.", min_profile="quick"),
    CheckSpec("intel.listeners", MODULE, "Listening ports matched against port indicators.", min_profile="quick"),
    CheckSpec("intel.ips", MODULE, "Observed addresses matched against IP indicators.", min_profile="quick"),
    CheckSpec("intel.user_agents", MODULE, "Web log user agents matched against indicators.", min_profile="standard"),
    CheckSpec("intel.urls", MODULE, "Web log URLs matched against URL indicators.", min_profile="standard"),
    CheckSpec("intel.web_signatures", MODULE, "Web and agentic-AI signatures matched against log targets.", min_profile="standard"),
]

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _rules(items: Any, kind: str, limit: int = 5000) -> list[dict[str, Any]]:
    if items is None:
        return []
    if not isinstance(items, list):
        raise ValueError(f"threat intel {kind} must be a list")
    rules = []
    for index, item in enumerate(items[:limit]):
        if isinstance(item, str):
            rules.append(
                {
                    "id": f"{kind}-{index+1}",
                    "value": item,
                    "pattern": item if kind in {"url_regexes", "process_regexes", "web_signatures"} else None,
                    "name": item if kind == "packages" else None,
                    "port": int(item) if kind == "ports" and item.isdigit() else None,
                    "proto": None,
                    "version_below": None,
                    "version_eq": None,
                    "severity": "high",
                    "description": item,
                }
            )
            continue
        if not isinstance(item, dict):
            raise ValueError(f"threat intel {kind}[{index}] must be a string or object")
        value = item.get("value", item.get("pattern", item.get("name", item.get("ip", item.get("port")))))
        rules.append(
            {
                "id": str(item.get("id") or f"{kind}-{index+1}"),
                "value": value,
                "pattern": item.get("pattern", value if kind in {"url_regexes", "process_regexes", "web_signatures"} else None),
                "name": item.get("name"),
                "port": item.get("port", value if kind == "ports" else None),
                "proto": item.get("proto"),
                "version_below": item.get("version_below", item.get("version_lt")),
                "version_eq": item.get("version_eq"),
                "severity": str(item.get("severity") or "high"),
                "description": str(item.get("description") or item.get("id") or kind),
            }
        )
    return rules


def prepare_feed(data: Any) -> dict[str, Any]:
    """Normalize a threat-intel document. Raises ValueError when the shape is unusable."""
    if not isinstance(data, dict):
        raise ValueError("threat intel must be a JSON object")
    indicators = data.get("indicators") if isinstance(data.get("indicators"), dict) else data
    feed = {
        "source": str(data.get("source") or "unnamed"),
        "generated": data.get("generated"),
        "description": str(data.get("description") or ""),
        "ips": _rules(indicators.get("ips"), "ips"),
        "user_agents": _rules(indicators.get("user_agents"), "user_agents"),
        "url_regexes": _rules(indicators.get("url_regexes"), "url_regexes"),
        "process_regexes": _rules(indicators.get("process_regexes"), "process_regexes"),
        "packages": _rules(indicators.get("packages"), "packages"),
        "ports": _rules(indicators.get("ports"), "ports"),
        "web_signatures": _rules(indicators.get("web_signatures"), "web_signatures"),
        "errors": [],
    }
    for key in ("url_regexes", "process_regexes", "web_signatures"):
        compiled = []
        for rule in feed[key]:
            pattern = str(rule.get("pattern") or "")
            if not pattern:
                feed["errors"].append(f"{rule['id']}: missing pattern")
                continue
            if len(pattern) > 500:
                feed["errors"].append(f"{rule['id']}: pattern is longer than 500 characters")
                continue
            try:
                rule["regex"] = re.compile(pattern)
            except re.error as exc:
                feed["errors"].append(f"{rule['id']}: {exc}")
                continue
            compiled.append(rule)
        feed[key] = compiled
    return feed


def _severity_status(matches: list[dict[str, Any]]) -> tuple[str, str]:
    if not matches:
        return "pass", "info"
    worst = max(matches, key=lambda item: SEVERITY_RANK.get(str(item.get("severity")), 0))
    severity = str(worst.get("severity") or "high")
    if severity not in SEVERITY_RANK:
        severity = "high"
    status = "fail" if severity in {"high", "critical"} else "warn"
    return status, severity


def _ip_hit(observed: str, rule_value: str) -> bool:
    try:
        if "/" in rule_value:
            network = ipaddress.ip_network(rule_value, strict=False)
            return ipaddress.ip_address(observed) in network
        return ipaddress.ip_address(observed) == ipaddress.ip_address(rule_value)
    except ValueError:
        return observed == rule_value


class ThreatModule(CheckModule):
    name = MODULE
    description = "Match packages, processes, listeners, and logs against a threat-intel JSON file."

    def specs(self) -> list[CheckSpec]:
        return list(SPECS)

    def run(self, ctx: Any) -> list[Any]:
        active = by_id(self.active(ctx))
        if ctx.threat_error:
            findings = []
            if "intel.feed" in active:
                findings.append(result(active["intel.feed"], "fail", "high", ctx.threat_error, {}, "Fix the threat-intel JSON file or omit --threat-intel."))
            for spec in active.values():
                if spec.id != "intel.feed":
                    findings.append(skipped(spec, "Threat intel did not load."))
            return findings
        feed = ctx.threat_feed
        if not feed:
            reason = "No threat-intel file was provided."
            return [skipped(spec, reason, "Pass --threat-intel with a JSON feed, or set threat_intel in the config.") for spec in active.values()]
        observed = _observe(ctx, active)
        matches = match_feed(feed, observed)
        out = []
        if "intel.feed" in active:
            counts = {key: len(feed.get(key) or []) for key in ("ips", "user_agents", "url_regexes", "process_regexes", "packages", "ports", "web_signatures")}
            errors = feed.get("errors") or []
            if errors:
                out.append(result(active["intel.feed"], "warn", "medium", f"Loaded feed {feed.get('source')} with {len(errors)} invalid indicator(s).", {"source": feed.get("source"), "generated": feed.get("generated"), "counts": counts, "errors": errors[:20]}, "Remove or repair the invalid patterns."))
            else:
                out.append(result(active["intel.feed"], "pass", "info", f"Loaded feed {feed.get('source')}.", {"source": feed.get("source"), "generated": feed.get("generated"), "counts": counts}))
        mapping = {
            "intel.packages": "packages",
            "intel.processes": "processes",
            "intel.listeners": "ports",
            "intel.ips": "ips",
            "intel.user_agents": "user_agents",
            "intel.urls": "urls",
            "intel.web_signatures": "web_signatures",
        }
        labels = {
            "packages": "package",
            "processes": "process",
            "ports": "listening port",
            "ips": "address",
            "user_agents": "user agent",
            "urls": "URL",
            "web_signatures": "web signature",
        }
        for check_id, key in mapping.items():
            if check_id not in active:
                continue
            spec = active[check_id]
            found = matches.get(key) or []
            if key == "packages" and not observed["packages_available"]:
                out.append(skipped(spec, observed["packages_error"] or "Package inventory was not available."))
                continue
            if key == "ports" and not observed["listeners_available"]:
                out.append(skipped(spec, observed["listeners_error"] or "Listeners were not available."))
                continue
            status, severity = _severity_status(found)
            if found:
                summary = f"{len(found)} {labels[key]} indicator(s) matched."
                remediation = "Investigate the matched indicator before treating it as a confirmed incident. Patch vulnerable packages and block confirmed malicious sources."
            else:
                summary = f"No {labels[key]} indicators matched."
                remediation = ""
            out.append(result(spec, status, severity, summary, {"matches": _public_matches(found)}, remediation))
        return out


def _public_matches(found: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for item in found[:40]:
        rows.append(
            {
                "id": item.get("id"),
                "severity": item.get("severity"),
                "description": item.get("description"),
                "observed": item.get("observed"),
            }
        )
    return rows


def _observe(ctx: Any, active: dict[str, CheckSpec]) -> dict[str, Any]:
    pkg = packages(ctx) if "intel.packages" in active else {"available": False, "packages": {}, "error": None}
    procs = processes(ctx) if "intel.processes" in active else []
    socks = listeners(ctx) if "intel.listeners" in active or "intel.ips" in active else {"available": False, "listeners": [], "error": None}
    ips: set[str] = set()
    user_agents: list[str] = []
    urls: list[str] = []
    if "intel.ips" in active:
        auth = auth_events(ctx)
        for event in auth.get("events") or []:
            ip = str(event.get("ip") or "")
            if ip:
                ips.add(ip)
        info = accounts(ctx)
        for line in info.get("hosts") or []:
            ips.update(_IP_RE.findall(line))
    reports = ctx.cache.get("web_reports")
    if reports is None and any(key in active for key in ("intel.ips", "intel.user_agents", "intel.urls", "intel.web_signatures")):
        from secops_audit.checks.web_logs import WebLogsModule

        if dig(ctx.config, "web_logs.sources", []):
            WebLogsModule().run(ctx)
            reports = ctx.cache.get("web_reports") or []
        else:
            reports = []
    for report in reports or []:
        for row in report.get("clients", {}).get("by_errors", []):
            if row.get("ip"):
                ips.add(str(row["ip"]))
        for row in report.get("clients", {}).get("by_probes", []):
            if row.get("ip"):
                ips.add(str(row["ip"]))
        for signature in report.get("probes", {}).get("signatures", []):
            for sample in signature.get("samples") or []:
                if sample.get("ip"):
                    ips.add(str(sample["ip"]))
    # Re-parse is unnecessary for URL and UA if we kept only samples. Collect from cached events when present.
    events = ctx.cache.get("web_events") or []
    for event in events:
        if getattr(event, "ip", ""):
            ips.add(event.ip)
        if getattr(event, "ua", ""):
            user_agents.append(event.ua)
        target = event.target if hasattr(event, "target") else ""
        if target:
            urls.append(target)
    if not events and reports:
        _collect_from_sources(ctx, urls, user_agents, ips)
    commands = []
    for proc in procs:
        text = " ".join(part for part in (getattr(proc, "cmdline", ""), getattr(proc, "comm", ""), getattr(proc, "exe", "") or "") if part)
        if "secops_audit" in text or "secops-audit" in text:
            continue
        if text:
            commands.append(text[:4000])
    return {
        "ips": sorted(ips),
        "user_agents": user_agents[:5000],
        "urls": urls[:5000],
        "commands": commands,
        "packages": pkg.get("packages") or {},
        "packages_available": bool(pkg.get("available")),
        "packages_error": pkg.get("error"),
        "listeners": socks.get("listeners") or [],
        "listeners_available": bool(socks.get("available")),
        "listeners_error": socks.get("error"),
    }


def _collect_from_sources(ctx: Any, urls: list[str], user_agents: list[str], ips: set[str]) -> None:
    """Read configured logs once so URL and user-agent rules see the same window as weblog checks."""
    from secops_audit.checks.web_logs import _number
    from secops_audit.config import threshold
    from secops_audit.parsers.accesslog import in_window, parse_log

    sources = dig(ctx.config, "web_logs.sources", []) or []
    window = dig(ctx.config, "web_logs.window_hours", None)
    if window is None:
        window = threshold(ctx.config, "log_window_hours", 24)
    max_bytes = int(float(threshold(ctx.config, "log_max_bytes", 20_000_000) or 20_000_000))
    for source in sources:
        if not isinstance(source, dict):
            continue
        path = str(source.get("path") or "")
        kind = str(source.get("type") or "combined")
        text = ctx.host.read_tail(path, max_bytes) if path else None
        if not text:
            continue
        try:
            events, _malformed = parse_log(text, kind, str(source.get("name") or path), source.get("fields") if isinstance(source.get("fields"), dict) else None)
        except ValueError:
            continue
        kept, _undated = in_window(events, ctx.now, _number(window, 24))
        for event in kept:
            if event.ip:
                ips.add(event.ip)
            if event.ua:
                user_agents.append(event.ua)
            if event.target:
                urls.append(event.target[:2000])


def match_feed(feed: dict[str, Any], observed: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    found: dict[str, list[dict[str, Any]]] = {
        "ips": [],
        "user_agents": [],
        "urls": [],
        "web_signatures": [],
        "processes": [],
        "packages": [],
        "ports": [],
    }
    for rule in feed.get("ips") or []:
        value = str(rule.get("value") or "")
        hits = [ip for ip in observed.get("ips") or [] if _ip_hit(ip, value)]
        for ip in hits[:10]:
            found["ips"].append(_hit(rule, ip))
    for rule in feed.get("user_agents") or []:
        needle = str(rule.get("value") or "").lower()
        if not needle:
            continue
        for agent in observed.get("user_agents") or []:
            if needle in agent.lower():
                found["user_agents"].append(_hit(rule, agent[:180]))
                break
    for key, bucket in (("url_regexes", "urls"), ("web_signatures", "web_signatures")):
        for rule in feed.get(key) or []:
            regex = rule.get("regex")
            if regex is None:
                continue
            for target in observed.get("urls") or []:
                match = regex.search(target[:8000])
                if match:
                    found[bucket].append(_hit(rule, match.group(0)[:180]))
                    break
    for rule in feed.get("process_regexes") or []:
        regex = rule.get("regex")
        if regex is None:
            continue
        for command in observed.get("commands") or []:
            match = regex.search(command[:8000])
            if match:
                found["processes"].append(_hit(rule, match.group(0)[:180]))
                break
    installed = observed.get("packages") or {}
    for rule in feed.get("packages") or []:
        name = str(rule.get("name") or rule.get("value") or "")
        if name not in installed:
            continue
        current = installed[name]
        below = rule.get("version_below")
        exact = rule.get("version_eq")
        matched = False
        if below:
            try:
                matched = version_lt(str(current), str(below))
            except ValueError:
                matched = False
        elif exact:
            try:
                matched = version_eq(str(current), str(exact))
            except ValueError:
                matched = False
        else:
            matched = True
        if matched:
            found["packages"].append(_hit(rule, f"{name} {current}"))
    for rule in feed.get("ports") or []:
        raw_port = rule.get("port")
        if raw_port is None:
            raw_port = rule.get("value")
        try:
            port = int(raw_port)
        except (TypeError, ValueError):
            continue
        proto = str(rule.get("proto") or "").lower()
        for listener in observed.get("listeners") or []:
            if int(listener.get("port") or -1) != port:
                continue
            if proto and str(listener.get("proto") or "") != proto:
                continue
            found["ports"].append(_hit(rule, f"{listener.get('proto')}:{listener.get('address')}:{port}"))
            break
    return found


def _hit(rule: dict[str, Any], observed: str) -> dict[str, Any]:
    return {
        "id": rule.get("id"),
        "severity": rule.get("severity") or "high",
        "description": rule.get("description") or "",
        "observed": observed,
    }
