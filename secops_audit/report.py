"""JSON, Markdown, and text reports."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from secops_audit import SCHEMA_VERSION, __version__
from secops_audit.models import SEVERITIES, STATUSES, Finding, exit_code, overall_label, sort_findings
from secops_audit.util import isoformat, json_ready


def build_report(
    findings: list[Finding],
    host: dict[str, Any],
    moment: datetime,
    profile: str,
) -> dict[str, Any]:
    ordered = sort_findings(findings)
    code = exit_code(ordered)
    counts = {status: 0 for status in STATUSES}
    by_severity = {severity: 0 for severity in SEVERITIES}
    for item in ordered:
        counts[item.status] += 1
        if item.status != "skipped":
            by_severity[item.severity] += 1
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "host",
        "tool": {"name": "secops-audit", "version": __version__},
        "timestamp": isoformat(moment),
        "profile": profile,
        "host": json_ready(host),
        "summary": {
            "overall": overall_label(code),
            "exit_code": code,
            "counts": counts,
            "by_severity": by_severity,
            "check_count": len(ordered),
        },
        "exit_code": code,
        "checks": [json_ready(item.to_dict()) for item in ordered],
    }


def build_inventory(reports: list[dict[str, Any]], moment: datetime) -> dict[str, Any]:
    codes = [int(report.get("exit_code") or 0) for report in reports]
    runtime = any(report.get("runtime_error") for report in reports) or any(code == 3 for code in codes)
    code = 3 if runtime else (max(codes) if codes else 0)
    return {
        "schema_version": SCHEMA_VERSION,
        "kind": "inventory",
        "tool": {"name": "secops-audit", "version": __version__},
        "timestamp": isoformat(moment),
        "summary": {
            "overall": overall_label(code),
            "exit_code": code,
            "hosts": len(reports),
            "by_host": [
                {
                    "target": report.get("target") or report.get("host", {}).get("hostname"),
                    "overall": report.get("summary", {}).get("overall"),
                    "exit_code": report.get("exit_code"),
                }
                for report in reports
            ],
        },
        "exit_code": code,
        "runtime_error": runtime,
        "reports": reports,
    }


def render(report: dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    if fmt == "markdown":
        return render_markdown(report)
    if fmt == "text":
        return render_text(report)
    raise ValueError(f"unknown format {fmt}")


def render_markdown(report: dict[str, Any]) -> str:
    if report.get("kind") == "inventory":
        return _markdown_inventory(report)
    return _markdown_host(report)


def render_text(report: dict[str, Any]) -> str:
    if report.get("kind") == "inventory":
        lines = [
            f"secops-audit {report['tool']['version']}  inventory  {report['timestamp']}",
            f"overall: {report['summary']['overall'].upper()}  exit: {report['exit_code']}  hosts: {report['summary']['hosts']}",
            "",
        ]
        for child in report.get("reports") or []:
            lines.append(render_text(child).rstrip())
            lines.append("")
        return "\n".join(lines).rstrip() + "\n"
    return _text_host(report)


def _markdown_inventory(report: dict[str, Any]) -> str:
    lines = [
        f"# Security audit inventory",
        "",
        f"**Overall:** {report['summary']['overall'].upper()}",
        f"**Exit code:** {report['exit_code']}",
        f"**Hosts:** {report['summary']['hosts']}",
        f"**Time:** {report['timestamp']}",
        "",
    ]
    for child in report.get("reports") or []:
        lines.append(_markdown_host(child).rstrip())
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def _host_name(report: dict[str, Any]) -> str:
    host = report.get("host") or {}
    return str(report.get("target") or host.get("hostname") or "host")


def _markdown_host(report: dict[str, Any]) -> str:
    summary = report.get("summary") or {}
    counts = summary.get("counts") or {}
    lines = [
        f"# Security audit — {_host_name(report)}",
        "",
        f"**Overall:** {str(summary.get('overall', 'error')).upper()}",
        f"**Exit code:** {report.get('exit_code')}",
        f"**Profile:** {report.get('profile')}",
        f"**Time:** {report.get('timestamp')}",
        "",
        "## Summary",
        "",
        "| Status | Count |",
        "| --- | ---: |",
    ]
    for status in STATUSES:
        lines.append(f"| {status} | {counts.get(status, 0)} |")
    lines.extend(["", "## Prioritized findings", ""])
    prioritized = [
        item
        for item in report.get("checks") or []
        if item.get("status") in {"warn", "fail"}
    ]
    if report.get("error"):
        lines.append(f"Runtime error: {report['error']}")
        lines.append("")
    if not prioritized:
        lines.append("No warn or fail findings.")
        lines.append("")
    for item in prioritized:
        lines.extend(_markdown_finding(item))
    lines.extend(["## All checks", ""])
    for item in report.get("checks") or []:
        lines.extend(_markdown_finding(item))
    return "\n".join(lines).rstrip() + "\n"


def _markdown_finding(item: dict[str, Any]) -> list[str]:
    status = str(item.get("status", "")).upper()
    severity = str(item.get("severity", ""))
    lines = [f"### [{status}] {severity} `{item.get('id')}`", "", str(item.get("summary") or ""), ""]
    remediation = item.get("remediation") or ""
    if remediation:
        lines.extend([f"Remediation: {remediation}", ""])
    return lines


def _text_host(report: dict[str, Any]) -> str:
    summary = report.get("summary") or {}
    counts = summary.get("counts") or {}
    count_text = " ".join(f"{status}={counts.get(status, 0)}" for status in STATUSES)
    lines = [
        f"secops-audit {report.get('tool', {}).get('version', __version__)}  {_host_name(report)}  {report.get('timestamp')}",
        f"profile: {report.get('profile')}  overall: {str(summary.get('overall', 'error')).upper()}  exit: {report.get('exit_code')}",
        f"summary: {count_text}",
        "",
    ]
    if report.get("error"):
        lines.append(f"runtime error: {report['error']}")
        lines.append("")
    for item in report.get("checks") or []:
        lines.append(f"[{str(item.get('status', '')).upper()}] {item.get('severity')}  {item.get('id')}")
        lines.append(f"  {item.get('summary')}")
        if item.get("remediation"):
            lines.append(f"  remediation: {item['remediation']}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
