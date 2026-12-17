"""Configurable Caddy, Nginx/Apache, and JSONL abuse checks."""

from __future__ import annotations

from typing import Any, Optional

from secops_audit.checks.base import CheckModule, by_id, prefer, result, skipped
from secops_audit.config import dig, threshold
from secops_audit.models import CheckSpec
from secops_audit.parsers.accesslog import PROBE_SIGNATURES, analyze_events, compile_probes, in_window, parse_log

MODULE = "web_logs_abuse"

SPECS = [
    CheckSpec("weblog.sources", MODULE, "Configured web and application logs can be read.", min_profile="standard"),
    CheckSpec("weblog.error_spike", MODULE, "4xx and 5xx rates inside the log window.", min_profile="standard"),
    CheckSpec("weblog.probes", MODULE, "Exploit, scanner, SSRF, and prompt-injection probes in logs.", min_profile="standard"),
    CheckSpec("weblog.clients", MODULE, "Top client addresses by probes and by errors.", min_profile="standard"),
]


def _number(value: Any, default: float) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return float(default)


class WebLogsModule(CheckModule):
    name = MODULE
    description = "Error spikes, exploit probes, and top clients in Caddy, combined, and JSONL logs."

    def specs(self) -> list[CheckSpec]:
        return list(SPECS)

    def run(self, ctx: Any) -> list[Any]:
        active = by_id(self.active(ctx))
        sources = dig(ctx.config, "web_logs.sources", []) or []
        if not sources:
            reason = "No web log sources are configured."
            return [skipped(spec, reason, "Add web_logs.sources in the config to analyze Caddy, Nginx, Apache, or JSONL logs.") for spec in active.values()]
        window = dig(ctx.config, "web_logs.window_hours", None)
        if window is None:
            window = threshold(ctx.config, "log_window_hours", 24)
        window_hours = _number(window, 24)
        max_bytes = int(_number(threshold(ctx.config, "log_max_bytes", 20_000_000), 20_000_000))
        extra = []
        for index, item in enumerate(dig(ctx.config, "web_logs.extra_probe_regexes", []) or []):
            if isinstance(item, str):
                extra.append({"id": f"extra-{index+1}", "pattern": item, "severity": "high", "description": "Configured probe"})
            elif isinstance(item, dict) and item.get("pattern"):
                extra.append(
                    {
                        "id": str(item.get("id") or f"extra-{index+1}"),
                        "pattern": str(item["pattern"]),
                        "severity": str(item.get("severity") or "high"),
                        "description": str(item.get("description") or "Configured probe"),
                    }
                )
        probes, probe_errors = compile_probes(list(PROBE_SIGNATURES) + extra)
        ignore = set(dig(ctx.config, "web_logs.ignore_probe_ids", []) or [])
        min_requests = int(_number(threshold(ctx.config, "min_requests", 40), 40))
        error_4xx = _number(threshold(ctx.config, "error_4xx_pct", 50), 50)
        error_5xx = _number(threshold(ctx.config, "error_5xx_pct", 5), 5)
        probe_high = int(_number(threshold(ctx.config, "probe_high_count", 50), 50))
        min_probes = int(_number(dig(ctx.config, "web_logs.min_probe_count", 1), 1))

        source_reports = []
        readable = 0
        missing = []
        for source in sources:
            if not isinstance(source, dict):
                missing.append({"name": "invalid", "error": "source is not an object"})
                continue
            name = str(source.get("name") or source.get("path") or "log")
            path = str(source.get("path") or "")
            kind = str(source.get("type") or "combined")
            text = ctx.host.read_tail(path, max_bytes) if path else None
            if text is None:
                missing.append({"name": name, "path": path, "error": "unreadable"})
                continue
            try:
                events, malformed = parse_log(text, kind, name, source.get("fields") if isinstance(source.get("fields"), dict) else None)
            except ValueError as exc:
                missing.append({"name": name, "path": path, "error": str(exc)})
                continue
            kept, undated = in_window(events, ctx.now, window_hours)
            readable += 1
            analysis = analyze_events(
                kept,
                probes=probes,
                min_requests=int(_number(source.get("min_requests", min_requests), min_requests)),
                error_4xx_pct=_number(source.get("error_4xx_pct", error_4xx), error_4xx),
                error_5xx_pct=_number(source.get("error_5xx_pct", error_5xx), error_5xx),
                probe_high_count=int(_number(source.get("probe_high_count", probe_high), probe_high)),
                min_probe_count=min_probes,
                ignore_probe_ids=ignore,
            )
            source_reports.append({"name": name, "path": path, "type": kind, "malformed": malformed, "undated": undated, "events": len(kept), **analysis})
        ctx.cache["web_reports"] = source_reports
        out = []
        if "weblog.sources" in active:
            out.append(_sources(active["weblog.sources"], readable, missing, probe_errors))
        if "weblog.error_spike" in active:
            out.append(_spike(active["weblog.error_spike"], source_reports, missing))
        if "weblog.probes" in active:
            out.append(_probes(active["weblog.probes"], source_reports, missing))
        if "weblog.clients" in active:
            out.append(_clients(active["weblog.clients"], source_reports, missing))
        return out


def _sources(spec: CheckSpec, readable: int, missing: list[dict[str, Any]], probe_errors: list[str]) -> Any:
    details = {"readable": readable, "missing": missing, "probe_errors": probe_errors}
    if readable == 0:
        return result(spec, "warn", "medium", "None of the configured log sources could be read.", details, "Check the paths and the permissions of the audit user.")
    if missing or probe_errors:
        return result(spec, "warn", "low", f"{readable} log source(s) read; {len(missing)} missing; {len(probe_errors)} bad probe pattern(s).", details, "Fix missing paths and invalid regular expressions.")
    return result(spec, "pass", "info", f"{readable} log source(s) read.", details)


def _worst(reports: list[dict[str, Any]], section: str) -> tuple[str, str, str]:
    status, severity, summary = "pass", "info", "No log data."
    if not reports:
        return "skipped", "info", "No readable log sources."
    for report in reports:
        part = report[section]
        status, severity = prefer(status, severity, part["status"], part["severity"])
        if prefer(part["status"], part["severity"], status, severity) == (part["status"], part["severity"]) and part["status"] in {"warn", "fail"}:
            summary = f"{report['name']}: {part['summary']}"
    if status in {"pass", "info"}:
        summary = reports[0][section]["summary"] if len(reports) == 1 else f"Checked {len(reports)} log source(s)."
    return status, severity, summary


def _spike(spec: CheckSpec, reports: list[dict[str, Any]], missing: list[dict[str, Any]]) -> Any:
    if not reports:
        return skipped(spec, "No readable log sources to measure error rates.")
    status, severity, summary = _worst(reports, "spike")
    details = {"sources": [{"name": item["name"], "counts": item["counts"], "summary": item["spike"]["summary"]} for item in reports], "missing": missing}
    remediation = ""
    if status in {"warn", "fail"}:
        remediation = "Compare the spike with a deploy or an upstream incident, then block abusive clients if the errors are probes."
    return result(spec, status, severity, summary, details, remediation)


def _probes(spec: CheckSpec, reports: list[dict[str, Any]], missing: list[dict[str, Any]]) -> Any:
    if not reports:
        return skipped(spec, "No readable log sources to scan for probes.")
    status, severity, summary = _worst(reports, "probes")
    signatures = []
    for item in reports:
        for signature in item["probes"]["signatures"]:
            signatures.append({"source": item["name"], **signature})
    details = {"signatures": signatures[:40], "missing": missing}
    remediation = ""
    if status in {"warn", "fail"}:
        remediation = "Confirm the paths returned 404 or were blocked. Add repeat offenders to the edge filter or fail2ban. Do not treat a probe line as proof of compromise by itself."
    return result(spec, status, severity, summary, details, remediation)


def _clients(spec: CheckSpec, reports: list[dict[str, Any]], missing: list[dict[str, Any]]) -> Any:
    if not reports:
        return skipped(spec, "No readable log sources for client totals.")
    by_probes: dict[str, int] = {}
    by_errors: dict[str, int] = {}
    for item in reports:
        for row in item["clients"]["by_probes"]:
            by_probes[row["ip"]] = by_probes.get(row["ip"], 0) + int(row["count"])
        for row in item["clients"]["by_errors"]:
            by_errors[row["ip"]] = by_errors.get(row["ip"], 0) + int(row["count"])

    def top(counter: dict[str, int]) -> list[dict[str, Any]]:
        ordered = sorted(counter.items(), key=lambda pair: (-pair[1], pair[0]))[:10]
        return [{"ip": ip, "count": count} for ip, count in ordered]

    probes = top(by_probes)
    errors = top(by_errors)
    summary = "No client accumulated probes or errors."
    if probes:
        summary = f"Top probe client {probes[0]['ip']} has {probes[0]['count']} hit(s)."
    elif errors:
        summary = f"Top error client {errors[0]['ip']} has {errors[0]['count']} error response(s)."
    return result(spec, "info", "info", summary, {"by_probes": probes, "by_errors": errors, "missing": missing})
